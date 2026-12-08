//! Thin simulator adapter wrapping `#![no_std]` `meshanthrope_core::agent::AnchorBeaconedAgent`.

use crate::agents::SimProtocolAgent;
use crate::protocols::{SimConfig, ANCHOR_MMR_CAPACITY};
use crate::workload::{NodeRole, Scenario, SimNode};
use meshanthrope_core::agent::{
    AgentStats, AnchorAgentConfig, AnchorBeaconedAgent, NodeAgent, NodeInput, NodeOutput,
    OutputSink, TimerId, TxTelemetry,
};
use meshanthrope_core::codec::BEACON_EXT_LEN;
use meshanthrope_core::reconcile::NodeRoleKind;
use meshanthrope_crypto::RustCryptoProvider;

const PLACEHOLDER_AGENT: AnchorBeaconedAgent<ANCHOR_MMR_CAPACITY, RustCryptoProvider> =
    AnchorBeaconedAgent::zeroed_placeholder(RustCryptoProvider);

/// Heap-boxed wrapper around `#![no_std]` `AnchorBeaconedAgent<512, RustCryptoProvider>`.
pub struct AnchorBeaconedSimAgent {
    inner: Box<AnchorBeaconedAgent<ANCHOR_MMR_CAPACITY, RustCryptoProvider>>,
    allow_beacons: bool,
}

impl AnchorBeaconedSimAgent {
    /// Construct an `AnchorBeaconedSimAgent` for `nd` without placing the large agent struct
    /// on the call stack (allocates via `zeroed_placeholder` + in-place `reset_with_config`).
    pub fn for_node(
        nd: &SimNode,
        scenario: &Scenario,
        cfg: &SimConfig,
        rep_slot: Option<(usize, usize)>,
    ) -> Self {
        let role = match nd.role {
            NodeRole::RepeaterHilltop => NodeRoleKind::HilltopAnchor,
            NodeRole::RooftopNode if nd.is_micro_anchor => NodeRoleKind::MicroAnchor,
            NodeRole::MobileVehicle => NodeRoleKind::MobileFerry,
            _ => NodeRoleKind::BatteryLeaf,
        };
        let is_spammer = nd.role == NodeRole::Spammer;

        let num_reps = rep_slot.map(|(_, total)| total).unwrap_or(1).max(1);
        let max_bcn_toa_ms = (cfg.phy.toa_us(BEACON_EXT_LEN) / 1000).max(1);
        let total_budget_ms = (scenario.duration_ms * 48) / 10_000;
        let total_allowed_beacons = (total_budget_ms / max_bcn_toa_ms) as usize;
        let min_interval_half_pct_s = ((num_reps as u64) * max_bcn_toa_ms * 225)
            .div_ceil(1_000)
            .max(30);
        let effective_beacon_interval_s = cfg
            .profiles
            .anchor_always_on
            .beacon_interval_s
            .clamp(30, 600)
            .max(min_interval_half_pct_s);

        let (beacon_slot_offset_ms, per_node_cap) = match rep_slot {
            Some((slot_i, total)) => {
                let offset =
                    (slot_i as u64 * effective_beacon_interval_s * 1000) / (total.max(1) as u64);
                let cap = if slot_i < total_allowed_beacons {
                    1 + (total_allowed_beacons - 1 - slot_i) / total.max(1)
                } else {
                    0
                };
                (offset, cap)
            }
            None => (0, 1),
        };
        let allow_beacons = role != NodeRoleKind::HilltopAnchor || per_node_cap > 0;

        let prof = &cfg.profiles;
        let agent_cfg = AnchorAgentConfig {
            node_uid: nd.node_uid,
            node_idx: nd.id as u16,
            role,
            board: nd.board.to_core(),
            power_source: AnchorAgentConfig::default_power_for_role(role),
            is_spammer,
            join_time_ms: nd.join_time_ms,
            region: cfg.region.to_sim_regime(),
            base_phy: cfg.phy.to_modulation(),
            working_freq_hz: cfg.region.default_freq_hz(),
            discovery_freq_hz: cfg.region.discovery_freq_hz(),
            tx_power_cb: nd.tx_power_dbm * 100,
            antenna_gain_cb: (nd.antenna_gain_dbi * 100.0).round() as i32,
            xtal_ppm: 20 + ((nd.id as u32 * 7) % 31),
            sim_duration_ms: scenario.duration_ms,
            beacon_interval_s: effective_beacon_interval_s,
            beacon_slot_offset_ms,
            max_beacons_in_sim: per_node_cap.max(1) as u32,
            inter_anchor_sync_interval_s: prof.anchor_always_on.inter_anchor_sync_interval_s,
            upstream_sync_interval_s: prof.micro_anchor_proxy.upstream_sync_interval_s,
            ferry_sync_interval_ms: if matches!(cfg.region, crate::radio::RegionConfig::Eu868) {
                25_000
            } else {
                18_000
            },
            bundle_max_items_per_frame: prof.anchor_always_on.bundle_max_items_per_frame,
            bundle_burst_cap: prof.anchor_always_on.bundle_burst_cap,
            ma_bundle_burst_cap: prof.micro_anchor_proxy.max_bundle_burst,
            disc_dwell_ms: prof.anchor_always_on.disc_dwell_ms,
            p2_suppress_util_pct: prof.anchor_always_on.p2_suppress_util_pct,
            neg_mode1_split_k: prof.anchor_always_on.neg_mode1_split_k,
            tdma_overlap_beacons: cfg.tdma_overlap_beacons,
            enable_cell_tdma: cfg.enable_cell_tdma,
            enable_uplink_ack: cfg.enable_uplink_ack,
            enable_adaptive_phy: cfg.enable_adaptive_phy,
            enable_fsk_local: cfg.enable_fsk_local,
            enable_cad_wake: cfg.enable_cad_wake,
            cad_wake_window_ms: prof.leaf_handheld_battery.cad_wake_window_ms,
            cad_wake_cooldown_ms: prof.leaf_handheld_battery.cad_wake_cooldown_ms,
            cursor_backoff_base_ms: prof.leaf_handheld_battery.cursor_backoff_base_ms,
            cursor_backoff_snr_scale_ms: prof.leaf_handheld_battery.cursor_backoff_snr_scale_ms,
            anchor_hyst_db_x4: (prof.leaf_handheld_battery.anchor_hyst_db * 4.0).round() as i16,
            uplink_retry_limit: prof.leaf_handheld_battery.uplink_retry_limit,
            p2_defer_backoff_ms: prof.leaf_handheld_battery.p2_defer_backoff_ms,
            direct_p2p_snr_margin_db_x4: (prof.leaf_handheld_battery.direct_p2p_snr_margin_db * 4.0)
                .round() as i16,
            alligator_cooldown_ms: 30_000,
        };

        let mut inner = Box::new(PLACEHOLDER_AGENT);
        inner.reset_with_config(agent_cfg, RustCryptoProvider);
        Self {
            inner,
            allow_beacons,
        }
    }
}

impl NodeAgent for AnchorBeaconedSimAgent {
    fn step(&mut self, input: NodeInput<'_>, out: &mut dyn OutputSink) {
        if !self.allow_beacons
            && matches!(
                input,
                NodeInput::Timer {
                    timer_id: TimerId::BeaconTick,
                    ..
                }
            )
        {
            return;
        }
        self.inner.step(input, out);
    }

    fn last_tx_telemetry(&self) -> Option<TxTelemetry> {
        self.inner.last_tx_telemetry()
    }

    fn telemetry_stats(&self) -> AgentStats {
        self.inner.telemetry_stats()
    }
}

impl SimProtocolAgent for AnchorBeaconedSimAgent {
    fn bootstrap(&mut self, now_ms: u64, out: &mut dyn OutputSink) {
        if self.allow_beacons {
            self.inner.bootstrap(now_ms, out);
        } else {
            struct FilterSink<'a> {
                dst: &'a mut dyn OutputSink,
            }
            impl OutputSink for FilterSink<'_> {
                fn push(&mut self, output: NodeOutput) -> bool {
                    if matches!(
                        output,
                        NodeOutput::SetTimer {
                            timer_id: TimerId::BeaconTick,
                            ..
                        }
                    ) {
                        return true;
                    }
                    self.dst.push(output)
                }
            }
            let mut filtered = FilterSink { dst: out };
            self.inner.bootstrap(now_ms, &mut filtered);
        }
    }
}
