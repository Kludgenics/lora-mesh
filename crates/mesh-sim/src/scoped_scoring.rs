//! Read-only recipient eligibility and scoped delivery / freshness scoring (`MA-41`).
//!
//! All decision rules (recipient disposition, event score classification, monotonic
//! `RecordIndex.version` precedence, generation-time freshness, `f64` ratios, and
//! right-censored `AoI95` rank) delegate directly to the Kani-verified [`mesh_sim_scoring`]
//! kernel. This module is strictly an evaluation observer owned by `SimEther` and is
//! never exposed to `SimProtocolAgent` implementations.

use std::collections::{BTreeMap, HashMap};

use mesh_sim_scoring::{
    aoi_p95_rank_index, bit_has, classify_event, classify_recipient, is_chat_deadline_event,
    ratio_pct, receipt_visible, rx_energy_mah_per_useful_byte, sorted_median_f64, sorted_p95_f64,
    summarize_squad_ttc50, ttc50_reached_rank, worst_squad_delivery_pct, ChatDeadlineCounts,
    DeliveryCounts, EventClassInput, EventScoreClass, FreshnessOutcome, PositionSample,
    PositionUpdate, RecipientCheckInput, RecipientDisposition, RxByteAttribution,
    SquadTtc50Summary, CHAT_DEADLINES_MS, ENERGY_MODEL_LIMITATIONS_NOTE,
};
use meshanthrope_apps::KIND_POSITION;
use serde::{Deserialize, Serialize};

use crate::workload::{AppEvent, NodeRole, Scenario};

/// Default public broadcast scope when an event carries no explicit `scope_id`.
pub const SCOPE_PUBLIC: u32 = 1;
/// First tactical squad broadcast scope (`101..=104`, mapped from `UserCohort::TacticalSquad(1..=4)`).
pub const SCOPE_SQUAD_BASE: u32 = 101;

/// Logical cohort label for reporting (independent of radio forwarding role).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UserCohort {
    Anchor,
    CivicPublic,
    TacticalSquad(u8),
    QuietSensor,
    NewClient,
    Spammer,
}

#[derive(Deserialize)]
struct RawAudienceMetadata {
    node_cohorts: Vec<UserCohort>,
    node_scopes: Vec<Vec<u32>>,
    #[serde(default)]
    event_scopes: Vec<Option<u32>>,
}

/// Companion read-only audience metadata paired with a [`Scenario`] without
/// altering public `Scenario` struct literals.
///
/// Fields are private so `node_scopes` is guaranteed sorted, deduplicated, and
/// cleared on non-audience roles (`Anchor` / `Spammer`), keeping binary-search
/// membership checks sound across direct construction and Serde deserialization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawAudienceMetadata")]
pub struct AudienceMetadata {
    node_cohorts: Vec<UserCohort>,
    node_scopes: Vec<Vec<u32>>,
    #[serde(default)]
    event_scopes: Vec<Option<u32>>,
}

impl TryFrom<RawAudienceMetadata> for AudienceMetadata {
    type Error = &'static str;

    fn try_from(mut raw: RawAudienceMetadata) -> Result<Self, Self::Error> {
        if raw.node_cohorts.len() != raw.node_scopes.len() {
            return Err("node_cohorts and node_scopes lengths must match");
        }
        for (idx, scopes) in raw.node_scopes.iter_mut().enumerate() {
            if matches!(
                raw.node_cohorts[idx],
                UserCohort::Anchor | UserCohort::Spammer
            ) {
                scopes.clear();
            } else {
                scopes.sort_unstable();
                scopes.dedup();
            }
        }
        Ok(Self {
            node_cohorts: raw.node_cohorts,
            node_scopes: raw.node_scopes,
            event_scopes: raw.event_scopes,
        })
    }
}

impl AudienceMetadata {
    /// Construct normalized audience metadata for `scenario` from per-node cohorts and scopes.
    pub fn new(
        scenario: &Scenario,
        node_cohorts: Vec<UserCohort>,
        mut node_scopes: Vec<Vec<u32>>,
        event_scopes: Vec<Option<u32>>,
    ) -> Self {
        assert_eq!(
            node_cohorts.len(),
            scenario.nodes.len(),
            "node_cohorts length must match scenario.nodes.len()"
        );
        assert_eq!(
            node_scopes.len(),
            scenario.nodes.len(),
            "node_scopes length must match scenario.nodes.len()"
        );
        assert!(
            event_scopes.is_empty() || event_scopes.len() == scenario.events.len(),
            "event_scopes must be empty or match scenario.events.len()"
        );

        for (node, scopes) in scenario.nodes.iter().zip(&mut node_scopes) {
            if matches!(node.role, NodeRole::RepeaterHilltop | NodeRole::Spammer) {
                scopes.clear();
            }
        }
        Self::try_from(RawAudienceMetadata {
            node_cohorts,
            node_scopes,
            event_scopes,
        })
        .expect("validated audience lengths")
    }

    /// Per-node cohort labels.
    #[inline]
    pub fn node_cohorts(&self) -> &[UserCohort] {
        &self.node_cohorts
    }

    /// Sorted, deduplicated broadcast `scope_id` subscriptions for `node_idx`.
    #[inline]
    pub fn node_scopes(&self, node_idx: usize) -> &[u32] {
        self.node_scopes.get(node_idx).map_or(&[], Vec::as_slice)
    }

    /// Optional per-event `scope_id` overrides.
    #[inline]
    pub fn event_scopes(&self) -> &[Option<u32>] {
        &self.event_scopes
    }

    /// Resolve the effective `scope_id` for event index `ev_idx`.
    #[inline]
    pub fn scope_for_event(&self, ev_idx: usize, ev: &AppEvent) -> u32 {
        if let Some(Some(explicit)) = self.event_scopes.get(ev_idx).copied() {
            explicit
        } else if let Some(idx) = ev.record_index {
            idx.scope_id
        } else {
            SCOPE_PUBLIC
        }
    }

    /// Returns `true` iff `node_idx` is subscribed to `scope_id`.
    #[inline]
    pub fn is_subscribed(&self, node_idx: usize, scope_id: u32) -> bool {
        self.node_scopes
            .get(node_idx)
            .is_some_and(|s| s.binary_search(&scope_id).is_ok())
    }

    /// Return a copy with every non-Anchor/non-Spammer node subscribed strictly to
    /// `SCOPE_PUBLIC` (`1`), preserving cohort labels and event scope overrides (`Plan §3`, `MA-48`).
    pub fn to_public_only(&self) -> Self {
        let node_scopes = self
            .node_cohorts
            .iter()
            .map(|cohort| {
                if matches!(cohort, UserCohort::Anchor | UserCohort::Spammer) {
                    Vec::new()
                } else {
                    vec![SCOPE_PUBLIC]
                }
            })
            .collect();
        Self {
            node_cohorts: self.node_cohorts.clone(),
            node_scopes,
            event_scopes: self.event_scopes.clone(),
        }
    }
}

/// Latest-wins position freshness identity key: `(origin_idx, scope_id, kind, logical_key)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FreshnessKey {
    pub origin_idx: usize,
    pub scope_id: u32,
    pub kind: u8,
    pub logical_key: Option<u32>,
}

/// Precomputed per-event eligibility entry inside [`ScopedAudienceIndex`].
///
/// Fields are private so frozen creation-time recipient dispositions and derived wire
/// position stamps cannot be mutated out of sync after index construction.
#[derive(Clone, Debug)]
pub struct EventAudience {
    ev_idx: usize,
    event_id: u32,
    tx_time_ms: u64,
    origin_idx: usize,
    scope_id: u32,
    position: Option<PositionUpdate>,
    score_class: EventScoreClass,
    is_directed: bool,
    is_chat_deadline_eligible: bool,
    payload_bytes: u64,
    freshness_key: Option<FreshnessKey>,
    /// Frozen creation-time classification indexed by receiver (`1 B` per node via `#[repr(u8)]`).
    recipients: Vec<RecipientDisposition>,
}

impl EventAudience {
    #[inline]
    pub fn ev_idx(&self) -> usize {
        self.ev_idx
    }

    #[inline]
    pub fn event_id(&self) -> u32 {
        self.event_id
    }

    #[inline]
    pub fn tx_time_ms(&self) -> u64 {
        self.tx_time_ms
    }

    #[inline]
    pub fn origin_idx(&self) -> usize {
        self.origin_idx
    }

    #[inline]
    pub fn scope_id(&self) -> u32 {
        self.scope_id
    }

    #[inline]
    pub fn score_class(&self) -> EventScoreClass {
        self.score_class
    }

    #[inline]
    pub fn is_directed(&self) -> bool {
        self.is_directed
    }

    #[inline]
    pub fn is_chat_deadline_eligible(&self) -> bool {
        self.is_chat_deadline_eligible
    }

    #[inline]
    pub fn payload_bytes(&self) -> u64 {
        self.payload_bytes
    }

    #[inline]
    pub fn freshness_key(&self) -> Option<FreshnessKey> {
        self.freshness_key
    }

    #[inline]
    pub fn recipients(&self) -> &[RecipientDisposition] {
        &self.recipients
    }
}

/// Read-only precomputed audience index built once per `(Scenario, AudienceMetadata)`.
#[derive(Clone, Debug)]
pub struct ScopedAudienceIndex {
    num_nodes: usize,
    duration_ms: u64,
    node_cohorts: Vec<UserCohort>,
    events: Vec<EventAudience>,
    /// Sorted indices into `events` of scored `LatestWinsPosition` events (`tx_time_ms` ascending),
    /// enabling single-pass streaming freshness aggregation across multi-hour tick schedules.
    position_events_by_tx: Vec<usize>,
}

impl ScopedAudienceIndex {
    #[inline]
    pub fn num_nodes(&self) -> usize {
        self.num_nodes
    }

    #[inline]
    pub fn duration_ms(&self) -> u64 {
        self.duration_ms
    }

    #[inline]
    pub fn node_cohorts(&self) -> &[UserCohort] {
        &self.node_cohorts
    }

    #[inline]
    pub fn events(&self) -> &[EventAudience] {
        &self.events
    }
}

/// Per-node energy and RX-attempt input supplied to [`ScopedAudienceIndex::score_extended`].
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct NodeEnergyInput {
    pub mah_per_day: f64,
    pub rx_attempt_ms: u64,
    pub failed_rx_attempt_ms: u64,
    pub rx_attempt_energy_mah: f64,
    /// Excludes infrastructure nodes (e.g., `MicroAnchor` relays) from battery-leaf `mAh/d`
    /// median/p95 percentiles so cohort summaries match `SimEther`'s `summary.leaf_mah_per_day` SSOT.
    pub is_infra_node: bool,
}

/// Serializable chat deadline window metrics (`5 s`, `15 s`, `30 s`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ChatDeadlineWindowReport {
    pub deadline_ms: u64,
    pub delivered_within: u64,
    pub eligible_in_window: u64,
    pub censored_pairs: u64,
    pub eligible_events: u64,
    pub censored_events: u64,
    pub pct: Option<f64>,
}

/// Serializable per-squad `TTC50` summary (`MA-43`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SquadTtc50Report {
    pub squad_id: u8,
    pub total_messages: u64,
    pub resolved_messages: u64,
    pub censored_messages: u64,
    pub median_ttc50_ms: Option<u64>,
    pub never_half_fraction: Option<f64>,
    pub delivery_pairs: u64,
    pub eligible_pairs: u64,
    pub delivery_pct: Option<f64>,
}

/// Serializable cross-squad `TTC50` aggregate (`MA-43`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SquadTtc50OverallReport {
    pub squads: Vec<SquadTtc50Report>,
    pub worst_squad_delivery_pct: Option<f64>,
}

/// Serializable 5-bucket RX byte attribution aggregate (`MA-43`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RxByteAttributionReport {
    pub relevant_app_bytes: u64,
    pub irrelevant_app_bytes: u64,
    pub mixed_frame_overhead_bytes: u64,
    pub control_bytes: u64,
    pub unknown_bytes: u64,
    pub total_rx_data_bytes: u64,
    pub total_all_rx_bytes: u64,
    pub wasted_rx_pct: Option<f64>,
    pub forwarding_relays: u64,
}

impl From<RxByteAttribution> for RxByteAttributionReport {
    fn from(a: RxByteAttribution) -> Self {
        Self {
            relevant_app_bytes: a.relevant_app_bytes,
            irrelevant_app_bytes: a.irrelevant_app_bytes,
            mixed_frame_overhead_bytes: a.mixed_frame_overhead_bytes,
            control_bytes: a.control_bytes,
            unknown_bytes: a.unknown_bytes,
            total_rx_data_bytes: a.total_rx_data_bytes(),
            total_all_rx_bytes: a.total_all_rx_bytes(),
            wasted_rx_pct: a.wasted_rx_pct(),
            forwarding_relays: a.forwarding_relays,
        }
    }
}

/// Serializable per-cohort modeled energy & RX-attempt cost summary (`MA-43`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CohortEnergyReport {
    pub cohort: UserCohort,
    pub node_count: u64,
    pub median_leaf_mah_per_day: Option<f64>,
    pub p95_leaf_mah_per_day: Option<f64>,
    pub observation_duration_ms: u64,
    pub total_rx_attempt_ms: u64,
    pub failed_rx_attempt_ms: u64,
    pub total_rx_energy_mah: f64,
    pub useful_unique_app_bytes: u64,
    pub rx_energy_mah_per_useful_byte: Option<f64>,
}

/// Extended scoped delivery-deadline, squad `TTC50`, RX byte attribution, and cohort energy
/// metrics exported alongside [`ScopedScoreReport`] (`MA-43`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExtendedScopedMetrics {
    pub chat_deadlines: Vec<ChatDeadlineWindowReport>,
    pub squad_ttc50: SquadTtc50OverallReport,
    pub rx_attribution: RxByteAttributionReport,
    pub cohort_energy: Vec<CohortEnergyReport>,
    pub observation_duration_ms: u64,
    pub energy_model_note: String,
}

/// Scoped delivery, pre-join backlog, and latest-wins position freshness summary (`MA-41` + `MA-43`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ScopedScoreReport {
    pub scoped_deliveries: u64,
    pub scoped_eligible: u64,
    pub scoped_pdr_pct: Option<f64>,
    pub scoped_msg_deliveries: u64,
    pub scoped_msg_eligible: u64,
    pub scoped_msg_pdr_pct: Option<f64>,
    pub pre_join_backlog_deliveries: u64,
    pub pre_join_backlog_eligible: u64,
    pub scoped_fresh_hits: u64,
    pub scoped_fresh_stale: u64,
    pub scoped_fresh_missing: u64,
    pub scoped_fresh_total: u64,
    pub scoped_fresh_pct: Option<f64>,
    pub aoi_p95_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extended_metrics: Option<ExtendedScopedMetrics>,
}

#[inline]
fn cohort_sort_key(cohort: UserCohort) -> (u8, u8) {
    match cohort {
        UserCohort::Anchor => (0, 0),
        UserCohort::CivicPublic => (1, 0),
        UserCohort::TacticalSquad(id) => (2, id),
        UserCohort::QuietSensor => (3, 0),
        UserCohort::NewClient => (4, 0),
        UserCohort::Spammer => (5, 0),
    }
}

#[inline]
fn is_non_audience_node(role: NodeRole, cohort: UserCohort) -> bool {
    matches!(role, NodeRole::RepeaterHilltop | NodeRole::Spammer)
        || matches!(cohort, UserCohort::Anchor | UserCohort::Spammer)
}

impl ScopedAudienceIndex {
    /// Build a frozen, read-only audience index from `scenario` and `meta`.
    pub fn build(scenario: &Scenario, meta: &AudienceMetadata) -> Self {
        Self::build_with_active_leaves(scenario, meta, None)
    }

    /// Build a frozen, read-only audience index, optionally intersecting recipient eligibility
    /// with `active_leaf_mask` (e.g., excluding `WorkloadPassive` non-application relays).
    pub fn build_with_active_leaves(
        scenario: &Scenario,
        meta: &AudienceMetadata,
        active_leaf_mask: Option<&[bool]>,
    ) -> Self {
        let num_nodes = scenario.nodes.len();
        // Reserve `u16::MAX` as an unreachable out-of-range sentinel so an out-of-bounds
        // `dest_idx >= num_nodes` never aliases a valid candidate node index.
        assert!(
            num_nodes <= u16::MAX as usize,
            "node count exceeds u16::MAX"
        );
        assert!(
            scenario.events.len() <= u32::MAX as usize,
            "event count exceeds u32::MAX"
        );
        assert_eq!(meta.node_cohorts.len(), num_nodes);
        assert_eq!(meta.node_scopes.len(), num_nodes);
        assert!(
            meta.event_scopes.is_empty() || meta.event_scopes.len() == scenario.events.len(),
            "event_scopes must be empty or match scenario.events.len()"
        );
        if let Some(mask) = active_leaf_mask {
            assert_eq!(mask.len(), num_nodes);
        }

        let is_eligible_leaf = |u: usize| -> bool {
            !is_non_audience_node(scenario.nodes[u].role, meta.node_cohorts[u])
                && active_leaf_mask.is_none_or(|m| m[u])
        };

        let mut events = Vec::with_capacity(scenario.events.len());

        for (ev_idx, ev) in scenario.events.iter().enumerate() {
            assert!(
                ev.origin_idx < num_nodes,
                "event {} origin_idx {} out of bounds for {} nodes",
                ev.event_id,
                ev.origin_idx,
                num_nodes
            );
            let origin_role = scenario.nodes[ev.origin_idx].role;
            let origin_cohort = meta.node_cohorts[ev.origin_idx];
            let origin_is_adversary =
                origin_role == NodeRole::Spammer || origin_cohort == UserCohort::Spammer;
            let scope_id = meta.scope_for_event(ev_idx, ev);

            let score_class = classify_event(EventClassInput {
                tx_time_ms: ev.tx_time_ms,
                horizon_ms: scenario.duration_ms,
                origin_is_adversary,
                record_kind: ev.record_index.map(|r| r.kind),
                record_flags: ev.record_index.map_or(0, |r| r.flags),
                fallback_is_position: ev.portnum == "POSITION_APP" || ev.is_pli,
                fallback_is_nodeinfo: ev.portnum == "NODEINFO_APP",
            });

            let position = (score_class == EventScoreClass::LatestWinsPosition).then(|| {
                PositionUpdate::new(ev.record_index.as_ref(), ev.tx_time_ms, ev_idx as u32)
            });
            let freshness_key = position.map(|update| FreshnessKey {
                origin_idx: ev.origin_idx,
                scope_id,
                kind: ev.record_index.map_or(KIND_POSITION, |idx| idx.kind),
                logical_key: update.logical_key(),
            });

            // `num_nodes <= u16::MAX`, so mapping any `dest_idx >= num_nodes` to `u16::MAX`
            // guarantees zero candidate matches (`u < num_nodes <= u16::MAX`).
            let dest_u16 = ev
                .dest_idx
                .map(|d| if d < num_nodes { d as u16 } else { u16::MAX });

            let mut recipients = Vec::new();

            if score_class != EventScoreClass::Excluded {
                recipients.reserve_exact(num_nodes);
                for u in 0..num_nodes {
                    let disp = classify_recipient(RecipientCheckInput {
                        origin_idx: ev.origin_idx as u16,
                        candidate_idx: u as u16,
                        dest_idx: dest_u16,
                        tx_time_ms: ev.tx_time_ms,
                        horizon_ms: scenario.duration_ms,
                        origin_is_adversary,
                        candidate_is_app_leaf: is_eligible_leaf(u),
                        candidate_is_subscribed: meta.is_subscribed(u, scope_id),
                        candidate_join_time_ms: scenario.nodes[u].join_time_ms,
                    });
                    recipients.push(disp);
                }
            }

            events.push(EventAudience {
                ev_idx,
                event_id: ev.event_id,
                tx_time_ms: ev.tx_time_ms,
                origin_idx: ev.origin_idx,
                scope_id,
                position,
                score_class,
                is_directed: ev.dest_idx.is_some(),
                is_chat_deadline_eligible: is_chat_deadline_event(
                    score_class,
                    ev.record_index.map(|r| r.kind),
                    &ev.portnum,
                ),
                payload_bytes: ev.payload_bytes as u64,
                freshness_key,
                recipients,
            });
        }

        let mut position_events_by_tx: Vec<usize> = events
            .iter()
            .filter(|ea| ea.position.is_some() && !ea.recipients.is_empty())
            .map(|ea| ea.ev_idx)
            .collect();
        position_events_by_tx.sort_by_key(|&idx| (events[idx].tx_time_ms, idx));

        Self {
            num_nodes,
            duration_ms: scenario.duration_ms,
            node_cohorts: meta.node_cohorts.clone(),
            events,
            position_events_by_tx,
        }
    }

    /// Return `(eligible_scoped, delivered_scoped, pre_join_eligible, pre_join_delivered)`
    /// for event index `ev_idx` using the exact frozen dispositions from `MA-41`.
    pub fn extended_event_counts(
        &self,
        ev_idx: usize,
        node_rx_bits: &[u64],
        ev_words: usize,
    ) -> (u32, u32, u32, u32) {
        let Some(ea) = self.events.get(ev_idx) else {
            return (0, 0, 0, 0);
        };
        if ea.score_class == EventScoreClass::Excluded {
            return (0, 0, 0, 0);
        }
        let mut elig = 0u32;
        let mut deliv = 0u32;
        let mut pre_elig = 0u32;
        let mut pre_deliv = 0u32;
        for (u, &disp) in ea.recipients.iter().enumerate() {
            let got = bit_has(node_rx_bits, ev_words, u, ev_idx);
            match disp {
                RecipientDisposition::Eligible => {
                    elig = elig.saturating_add(1);
                    if got {
                        deliv = deliv.saturating_add(1);
                    }
                }
                RecipientDisposition::PreJoinBacklog => {
                    pre_elig = pre_elig.saturating_add(1);
                    if got {
                        pre_deliv = pre_deliv.saturating_add(1);
                    }
                }
                RecipientDisposition::Excluded => {}
            }
        }
        (elig, deliv, pre_elig, pre_deliv)
    }

    /// Compute extended `MA-43` metrics (chat deadlines, squad `TTC50`, 5-bucket RX attribution,
    /// and per-cohort modeled energy / RX attempt costs) strictly from frozen MA-41 dispositions.
    pub fn score_extended(
        &self,
        node_rx_bits: &[u64],
        ev_words: usize,
        rx_times: &HashMap<(usize, usize), u64>,
        per_node_rx_attr: &[RxByteAttribution],
        per_node_energy: &[NodeEnergyInput],
        horizon_ms: u64,
    ) -> ExtendedScopedMetrics {
        let effective_horizon = horizon_ms.min(self.duration_ms);

        // 1. Chat deadline windows (5 s, 15 s, 30 s) with explicit censoring.
        let mut deadline_counters = [
            ChatDeadlineCounts::new(CHAT_DEADLINES_MS[0]),
            ChatDeadlineCounts::new(CHAT_DEADLINES_MS[1]),
            ChatDeadlineCounts::new(CHAT_DEADLINES_MS[2]),
        ];
        for ea in &self.events {
            if !ea.is_chat_deadline_eligible || ea.tx_time_ms >= effective_horizon {
                continue;
            }
            for dc in &mut deadline_counters {
                dc.observe_event(ea.tx_time_ms, effective_horizon);
            }
            for (u, &disp) in ea.recipients.iter().enumerate() {
                if disp != RecipientDisposition::Eligible {
                    continue;
                }
                let rx_opt = if bit_has(node_rx_bits, ev_words, u, ea.ev_idx) {
                    rx_times.get(&(u, ea.ev_idx)).copied()
                } else {
                    None
                };
                for dc in &mut deadline_counters {
                    dc.observe_pair(ea.tx_time_ms, effective_horizon, rx_opt);
                }
            }
        }
        let chat_deadlines = deadline_counters
            .iter()
            .map(|dc| {
                let w = dc.to_window();
                ChatDeadlineWindowReport {
                    deadline_ms: w.deadline_ms,
                    delivered_within: w.delivered_within,
                    eligible_in_window: w.eligible_in_window,
                    censored_pairs: w.censored_pairs,
                    eligible_events: w.eligible_events,
                    censored_events: w.censored_events,
                    pct: w.pct,
                }
            })
            .collect();

        // 2. Squad TTC50 (per tactical squad, non-public non-directed immutable messages).
        let mut squad_ids: Vec<u8> = self
            .node_cohorts
            .iter()
            .filter_map(|c| match *c {
                UserCohort::TacticalSquad(id) => Some(id),
                _ => None,
            })
            .collect();
        squad_ids.sort_unstable();
        squad_ids.dedup();

        let mut squad_summaries: Vec<SquadTtc50Summary> = Vec::with_capacity(squad_ids.len());
        let mut squad_reports: Vec<SquadTtc50Report> = Vec::with_capacity(squad_ids.len());
        for sq_id in squad_ids {
            let Some(sq_off) = sq_id.checked_sub(1) else {
                continue;
            };
            let squad_scope_id = SCOPE_SQUAD_BASE + u32::from(sq_off);
            let mut total_msgs = 0u64;
            let mut resolved_ttc50 = Vec::new();
            let mut deliv_pairs = 0u64;
            let mut elig_pairs = 0u64;
            let mut lats = Vec::new();

            for ea in &self.events {
                if ea.score_class != EventScoreClass::ImmutableMessage
                    || ea.is_directed
                    || ea.scope_id != squad_scope_id
                    || ea.tx_time_ms >= effective_horizon
                {
                    continue;
                }
                let mut sq_elig = 0u64;
                lats.clear();
                for (u, &disp) in ea.recipients.iter().enumerate() {
                    if disp != RecipientDisposition::Eligible {
                        continue;
                    }
                    sq_elig += 1;
                    if bit_has(node_rx_bits, ev_words, u, ea.ev_idx) {
                        if let Some(&rx_ms) = rx_times.get(&(u, ea.ev_idx)) {
                            if receipt_visible(ea.tx_time_ms, rx_ms, rx_ms, effective_horizon) {
                                lats.push(rx_ms - ea.tx_time_ms);
                            }
                        }
                    }
                }
                if sq_elig == 0 {
                    continue;
                }
                total_msgs += 1;
                elig_pairs += sq_elig;
                deliv_pairs += lats.len() as u64;
                if let Some(rank0) = ttc50_reached_rank(sq_elig, lats.len() as u64) {
                    lats.sort_unstable();
                    resolved_ttc50.push(lats[rank0 as usize]);
                }
            }

            let summary =
                summarize_squad_ttc50(&mut resolved_ttc50, total_msgs, deliv_pairs, elig_pairs);
            squad_reports.push(SquadTtc50Report {
                squad_id: sq_id,
                total_messages: summary.total_messages,
                resolved_messages: summary.resolved_messages,
                censored_messages: summary.censored_messages,
                median_ttc50_ms: summary.median_ttc50_ms,
                never_half_fraction: summary.never_half_fraction,
                delivery_pairs: summary.delivery_pairs,
                eligible_pairs: summary.eligible_pairs,
                delivery_pct: summary.delivery_pct,
            });
            squad_summaries.push(summary);
        }
        let worst_squad = worst_squad_delivery_pct(&squad_summaries);

        // 3. Aggregate 5-bucket RX byte attribution (forwarding tracked separately).
        let mut total_rx_attr = RxByteAttribution::default();
        for attr in per_node_rx_attr {
            total_rx_attr = total_rx_attr.merge(*attr);
        }

        // 4. Per-cohort useful unique app bytes (eligible causal receipts within effective_horizon only).
        let mut useful_bytes_per_node = vec![0u64; self.num_nodes];
        for ea in &self.events {
            if ea.score_class == EventScoreClass::Excluded || ea.tx_time_ms >= effective_horizon {
                continue;
            }
            for (u, &disp) in ea.recipients.iter().enumerate() {
                if disp == RecipientDisposition::Eligible
                    && bit_has(node_rx_bits, ev_words, u, ea.ev_idx)
                    && rx_times
                        .get(&(u, ea.ev_idx))
                        .is_some_and(|&t| receipt_visible(ea.tx_time_ms, t, t, effective_horizon))
                {
                    useful_bytes_per_node[u] =
                        useful_bytes_per_node[u].saturating_add(ea.payload_bytes);
                }
            }
        }

        // 5. Per-cohort modeled energy & RX-attempt cost summary.
        let mut cohort_groups: BTreeMap<(u8, u8), (UserCohort, Vec<usize>)> = BTreeMap::new();
        for (u, &cohort) in self.node_cohorts.iter().enumerate() {
            cohort_groups
                .entry(cohort_sort_key(cohort))
                .or_insert_with(|| (cohort, Vec::new()))
                .1
                .push(u);
        }
        let mut cohort_energy = Vec::with_capacity(cohort_groups.len());
        for (_, (cohort, nodes)) in cohort_groups {
            let mut mah_vals: Vec<f64> = Vec::with_capacity(nodes.len());
            let mut total_rx_attempt_ms = 0u64;
            let mut failed_rx_attempt_ms = 0u64;
            let mut total_rx_energy_mah = 0.0f64;
            let mut useful_unique_app_bytes = 0u64;
            for &u in &nodes {
                if let Some(en) = per_node_energy.get(u) {
                    if !en.is_infra_node {
                        mah_vals.push(en.mah_per_day);
                    }
                    total_rx_attempt_ms = total_rx_attempt_ms.saturating_add(en.rx_attempt_ms);
                    failed_rx_attempt_ms =
                        failed_rx_attempt_ms.saturating_add(en.failed_rx_attempt_ms);
                    total_rx_energy_mah += en.rx_attempt_energy_mah;
                }
                useful_unique_app_bytes =
                    useful_unique_app_bytes.saturating_add(useful_bytes_per_node[u]);
            }
            mah_vals.sort_by(|a, b| a.total_cmp(b));
            cohort_energy.push(CohortEnergyReport {
                cohort,
                node_count: nodes.len() as u64,
                median_leaf_mah_per_day: sorted_median_f64(&mah_vals),
                p95_leaf_mah_per_day: sorted_p95_f64(&mah_vals),
                observation_duration_ms: effective_horizon,
                total_rx_attempt_ms,
                failed_rx_attempt_ms,
                total_rx_energy_mah,
                useful_unique_app_bytes,
                rx_energy_mah_per_useful_byte: rx_energy_mah_per_useful_byte(
                    total_rx_energy_mah,
                    useful_unique_app_bytes,
                ),
            });
        }

        ExtendedScopedMetrics {
            chat_deadlines,
            squad_ttc50: SquadTtc50OverallReport {
                squads: squad_reports,
                worst_squad_delivery_pct: worst_squad,
            },
            rx_attribution: total_rx_attr.into(),
            cohort_energy,
            observation_duration_ms: effective_horizon,
            energy_model_note: ENERGY_MODEL_LIMITATIONS_NOTE.to_string(),
        }
    }

    /// Final bitsets contain no timing information and can only score the full run.
    pub fn score_end_of_run(&self, node_rx_bits: &[u64], ev_words: usize) -> ScopedScoreReport {
        self.score_internal(
            node_rx_bits,
            ev_words,
            None,
            &[self.duration_ms],
            self.duration_ms,
        )
    }

    /// Score scoped delivery, pre-join backlog, and fixed-tick position freshness / `AoI95`
    /// using exact per-`(node_idx, ev_idx)` first-delivery timestamps (`rx_times`). Explicit ticks and receipts must precede the exclusive
    /// horizon. An empty schedule requests a final snapshot at the cutoff.
    pub fn score_at_ticks(
        &self,
        node_rx_bits: &[u64],
        ev_words: usize,
        rx_times: &HashMap<(usize, usize), u64>,
        sample_ticks_ms: &[u64],
        horizon_ms: u64,
    ) -> ScopedScoreReport {
        let effective_horizon = horizon_ms.min(self.duration_ms);
        let filtered_ticks: Vec<u64> = if sample_ticks_ms.is_empty() {
            vec![effective_horizon]
        } else {
            sample_ticks_ms
                .iter()
                .copied()
                .filter(|&t| t < effective_horizon)
                .collect()
        };
        self.score_internal(
            node_rx_bits,
            ev_words,
            Some(rx_times),
            &filtered_ticks,
            effective_horizon,
        )
    }

    fn score_internal(
        &self,
        node_rx_bits: &[u64],
        ev_words: usize,
        rx_times: Option<&HashMap<(usize, usize), u64>>,
        ticks: &[u64],
        horizon_ms: u64,
    ) -> ScopedScoreReport {
        let received = |u: usize, ev_idx: usize, tick: u64| -> bool {
            if !bit_has(node_rx_bits, ev_words, u, ev_idx) {
                return false;
            }
            rx_times.is_none_or(|m| {
                m.get(&(u, ev_idx)).is_some_and(|&t| {
                    receipt_visible(self.events[ev_idx].tx_time_ms, t, tick, horizon_ms)
                })
            })
        };

        let mut counts = DeliveryCounts::default();
        for ea in &self.events {
            if ea.tx_time_ms >= horizon_ms {
                continue;
            }
            for (u, &disp) in ea.recipients.iter().enumerate() {
                if disp != RecipientDisposition::Excluded {
                    counts.observe(ea.score_class, disp, received(u, ea.ev_idx, horizon_ms));
                }
            }
        }
        let DeliveryCounts {
            scoped_deliveries,
            scoped_eligible,
            scoped_msg_deliveries,
            scoped_msg_eligible,
            pre_join_backlog_deliveries,
            pre_join_backlog_eligible,
        } = counts;

        let scoped_pdr_pct = ratio_pct(scoped_deliveries, scoped_eligible);
        let scoped_msg_pdr_pct = ratio_pct(scoped_msg_deliveries, scoped_msg_eligible);

        let mut scoped_fresh_hits = 0u64;
        let mut scoped_fresh_stale = 0u64;
        let mut scoped_fresh_missing = 0u64;
        let mut scoped_fresh_total = 0u64;
        let mut observed_ages_ms: Vec<u64> = Vec::new();

        // Sort requested ticks while preserving duplicate tick queries (monotonic `PositionSample`
        // lets us stream creations and receipts after sorting ticks and receipt times
        // instead of rescanning every event on every tick).
        let mut sorted_ticks: Vec<u64> = ticks.to_vec();
        sorted_ticks.sort_unstable();

        if !sorted_ticks.is_empty() && !self.position_events_by_tx.is_empty() {
            let mut samples = BTreeMap::<(FreshnessKey, usize), PositionSample>::new();
            // Keep only time and indices. The immutable event table owns keys and updates.
            let mut delayed_receipts = Vec::new();
            if let Some(rx_map) = rx_times {
                for &ev_idx in &self.position_events_by_tx {
                    let ea = &self.events[ev_idx];
                    if ea.tx_time_ms >= horizon_ms {
                        break;
                    }
                    for (u, &disp) in ea.recipients.iter().enumerate() {
                        if disp != RecipientDisposition::Eligible {
                            continue;
                        }
                        if bit_has(node_rx_bits, ev_words, u, ev_idx) {
                            if let Some(&rx_ms) = rx_map.get(&(u, ev_idx)) {
                                // `receipt_visible(tx, rx, rx, horizon)` <=> `tx <= rx && rx < horizon`.
                                if receipt_visible(ea.tx_time_ms, rx_ms, rx_ms, horizon_ms) {
                                    delayed_receipts.push((rx_ms, ev_idx, u));
                                }
                            }
                        }
                    }
                }
                delayed_receipts.sort_unstable();
            }

            let mut pos_cursor = 0usize;
            let mut rx_cursor = 0usize;

            for &tick_ms in &sorted_ticks {
                while pos_cursor < self.position_events_by_tx.len() {
                    let ev_idx = self.position_events_by_tx[pos_cursor];
                    let ea = &self.events[ev_idx];
                    if ea.tx_time_ms > tick_ms || ea.tx_time_ms >= horizon_ms {
                        break;
                    }
                    pos_cursor += 1;
                    let (Some(key), Some(update)) = (ea.freshness_key, ea.position) else {
                        continue;
                    };
                    for (u, &disp) in ea.recipients.iter().enumerate() {
                        if disp == RecipientDisposition::Excluded {
                            continue;
                        }
                        let immediate_rx =
                            rx_times.is_none() && bit_has(node_rx_bits, ev_words, u, ev_idx);
                        samples
                            .entry((key, u))
                            .or_insert_with(|| PositionSample::for_key(key.logical_key))
                            .observe_update(disp, update, immediate_rx);
                    }
                }

                while rx_cursor < delayed_receipts.len() {
                    let (rx_ms, ev_idx, u) = delayed_receipts[rx_cursor];
                    if rx_ms > tick_ms {
                        break;
                    }
                    rx_cursor += 1;
                    let ea = &self.events[ev_idx];
                    let (Some(key), Some(update)) = (ea.freshness_key, ea.position) else {
                        unreachable!("position index contains only position events");
                    };
                    // Causality guarantees creation has already run for this receiver.
                    samples
                        .get_mut(&(key, u))
                        .expect("receipt must follow creation")
                        .observe_update(ea.recipients[u], update, true);
                }

                for outcome in samples
                    .values()
                    .filter_map(|sample| sample.outcome(tick_ms))
                {
                    scoped_fresh_total += 1;
                    match outcome {
                        FreshnessOutcome::Fresh { age_ms } => {
                            observed_ages_ms.push(age_ms);
                            scoped_fresh_hits += 1;
                        }
                        FreshnessOutcome::Stale { age_ms } => {
                            observed_ages_ms.push(age_ms);
                            scoped_fresh_stale += 1;
                        }
                        FreshnessOutcome::Missing => {
                            scoped_fresh_missing += 1;
                            scoped_fresh_stale += 1;
                        }
                    }
                }
            }
        }

        let scoped_fresh_pct = ratio_pct(scoped_fresh_hits, scoped_fresh_total);
        let aoi_p95_ms =
            aoi_p95_rank_index(scoped_fresh_total, observed_ages_ms.len()).map(|rank| {
                observed_ages_ms.sort_unstable();
                observed_ages_ms[rank]
            });

        ScopedScoreReport {
            scoped_deliveries,
            scoped_eligible,
            scoped_pdr_pct,
            scoped_msg_deliveries,
            scoped_msg_eligible,
            scoped_msg_pdr_pct,
            pre_join_backlog_deliveries,
            pre_join_backlog_eligible,
            scoped_fresh_hits,
            scoped_fresh_stale,
            scoped_fresh_missing,
            scoped_fresh_total,
            scoped_fresh_pct,
            aoi_p95_ms,
            extended_metrics: None,
        }
    }
}
