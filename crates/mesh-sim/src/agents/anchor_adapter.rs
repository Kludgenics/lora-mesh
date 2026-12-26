//! Thin simulator adapter wrapping `#![no_std]` `meshanthrope_core::agent::AnchorBeaconedAgent`.

use crate::agents::SimProtocolAgent;
use crate::protocols::{SimConfig, ANCHOR_MMR_CAPACITY};
use crate::workload::{NodeRole, Scenario, SimNode};
use meshanthrope_core::agent::{
    AgentStats, AnchorAgentConfig, AnchorBeaconedAgent, NodeAgent, NodeInput, NodeOutput,
    OutputSink, SimRuntimeHooks, TimerId, TxTelemetry,
};
use meshanthrope_core::codec::BEACON_EXT_LEN;
use meshanthrope_core::reconcile::NodeRoleKind;
use meshanthrope_crypto::RustCryptoProvider;

const SIM_RECORD_ARENA_BYTES: usize = 32_768;

#[allow(clippy::large_const_arrays)]
const PLACEHOLDER_AGENT: AnchorBeaconedAgent<
    ANCHOR_MMR_CAPACITY,
    RustCryptoProvider,
    SIM_RECORD_ARENA_BYTES,
> = AnchorBeaconedAgent::zeroed_placeholder(RustCryptoProvider);

/// Heap-boxed wrapper around `#![no_std]` `AnchorBeaconedAgent<512, RustCryptoProvider, 16384>`.
pub struct AnchorBeaconedSimAgent {
    inner:
        Box<AnchorBeaconedAgent<ANCHOR_MMR_CAPACITY, RustCryptoProvider, SIM_RECORD_ARENA_BYTES>>,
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
        Self::for_node_with_scope_mask(
            nd,
            scenario,
            cfg,
            rep_slot,
            meshanthrope_core::iblt::ScopeMask64::ALL,
        )
    }

    pub fn for_node_with_scope_mask(
        nd: &SimNode,
        scenario: &Scenario,
        cfg: &SimConfig,
        rep_slot: Option<(usize, usize)>,
        local_scope_mask: meshanthrope_core::iblt::ScopeMask64,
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

        let effective_rep_slot = cfg.hilltop_beacon_slot(scenario, nd.id, rep_slot);
        let (beacon_slot_offset_ms, per_node_cap) = match effective_rep_slot {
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

        let cell_parity = match effective_rep_slot {
            Some((slot_i, _)) => slot_i as u8,
            None => nd.id as u8,
        };
        let working_freq_hz = meshanthrope_core::agent::eu868_cell_home_freq_hz(
            cfg.region.to_sim_regime(),
            cfg.phy.to_modulation(),
            cfg.region.default_freq_hz(),
            cell_parity,
            cfg.channel_plan.to_core().is_eu_h17_dual_cell(),
        );

        let prof = &cfg.profiles;
        let agent_cfg = AnchorAgentConfig {
            node_uid: nd.node_uid,
            node_idx: nd.id as u16,
            role,
            board: nd.board.to_core(),
            idle_sleep_policy: meshanthrope_core::mission_sleep::IdleSleepPolicy::LowestWakeCapable,
            power_source: AnchorAgentConfig::default_power_for_role(role),
            join_time_ms: nd.join_time_ms,
            region: cfg.region.to_sim_regime(),
            base_phy: cfg.phy.to_modulation(),
            working_freq_hz,
            discovery_freq_hz: cfg.region.discovery_freq_hz(),
            tx_power_cb: nd.tx_power_dbm * 100,
            antenna_gain_cb: (nd.antenna_gain_dbi * 100.0).round() as i32,
            xtal_ppm: 20 + ((nd.id as u32 * 7) % 31),
            beacon_interval_s: effective_beacon_interval_s,
            beacon_slot_offset_ms,
            inter_anchor_sync_interval_s: prof.anchor_always_on.inter_anchor_sync_interval_s,
            upstream_sync_interval_s: prof.micro_anchor_proxy.upstream_sync_interval_s,
            ferry_sync_interval_ms: prof.micro_anchor_proxy.ferry_sync_interval_ms,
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
            enable_tpc: cfg.enable_tpc || prof.leaf_handheld_battery.enable_tpc,
            tpc_target_snr_margin_qdb: prof.leaf_handheld_battery.tpc_target_snr_margin_qdb,
            tpc_min_power_dbm: prof.leaf_handheld_battery.tpc_min_power_dbm,
            tpc_step_db: prof.leaf_handheld_battery.tpc_step_db,
            tpc_hysteresis_frames: prof.leaf_handheld_battery.tpc_hysteresis_frames,
            tpc_fail_restore_misses: prof.leaf_handheld_battery.tpc_fail_restore_misses,
            cad_wake_window_ms: prof.leaf_handheld_battery.cad_wake_window_ms,
            cad_wake_cooldown_ms: prof.leaf_handheld_battery.cad_wake_cooldown_ms,
            cursor_backoff_base_ms: prof.leaf_handheld_battery.cursor_backoff_base_ms,
            cursor_backoff_snr_scale_ms: prof.leaf_handheld_battery.cursor_backoff_snr_scale_ms,
            anchor_hyst_db_x4: (prof.leaf_handheld_battery.anchor_hyst_db * 4.0).round() as i16,
            uplink_retry_limit: prof.leaf_handheld_battery.uplink_retry_limit,
            p2_defer_backoff_ms: prof.leaf_handheld_battery.p2_defer_backoff_ms,
            direct_p2p_snr_margin_db_x4: (prof.leaf_handheld_battery.direct_p2p_snr_margin_db * 4.0)
                .round() as i16,
            alligator_cooldown_ms: prof.leaf_handheld_battery.alligator_cooldown_ms,
            active_chat_hold_ms: prof.leaf_handheld_battery.active_chat_hold_ms,
            clock_source: if nd.board.to_core().profile().has_ext_xtal32k {
                meshanthrope_core::rtc_margin::ClockSource::Xtal32k {
                    ppm: 20 + ((nd.id as u32 * 7) % 31),
                }
            } else {
                meshanthrope_core::rtc_margin::ClockSource::UncalibratedRc
            },
            enable_inter_anchor_state_sync: prof.anchor_always_on.enable_inter_anchor_state_sync,
            state_sync_max_items: prof.anchor_always_on.state_sync_max_items,
            enable_fast_backbone: prof.anchor_always_on.enable_fast_backbone,
            backbone_phy_mode: prof.anchor_always_on.backbone_phy_mode,
            backbone_period_ms: prof.anchor_always_on.backbone_period_ms,
            backbone_window_ms: prof.anchor_always_on.backbone_window_ms,
            enable_sync_circuit: prof.anchor_always_on.enable_sync_circuit,
            circuit_p2_suppress_util_pct: prof.anchor_always_on.circuit_p2_suppress_util_pct,
            enable_compact_bundle: prof.anchor_always_on.enable_compact_bundle,
            chunk_parity_mode: cfg.chunk_parity_mode.to_core(),
            reconcile_mode: cfg.reconcile_mode.to_core(),
            enable_sack_rlnc: cfg.enable_sack_rlnc,
            coalesce_schedule: cfg.coalesce_schedule,
            enable_ma_coalesce: cfg.enable_ma_coalesce,
            enable_eu_sf7_upshift: cfg.enable_eu_sf7_upshift,
            channel_plan: cfg.channel_plan.to_core(),
            immediate_flush_delay_ms: prof.anchor_always_on.immediate_flush_delay_ms,
            micro_anchor_coalesce_delay_ms: prof.micro_anchor_proxy.micro_anchor_coalesce_delay_ms,
            micro_pull_min_interval_ms: prof.micro_anchor_proxy.micro_pull_min_interval_ms,
            leaf_slot_rx_window_ms: prof.leaf_handheld_battery.leaf_slot_rx_window_ms,
            adaptive_phy_snr_margin_qdb: prof.leaf_handheld_battery.adaptive_phy_snr_margin_qdb,
            ma_reply_cooldown_ms: prof.micro_anchor_proxy.ma_reply_cooldown_ms,
            ma_suppress_when_hilltop_heard: prof.micro_anchor_proxy.ma_suppress_when_hilltop_heard,
            enable_scoped_sync: cfg.enable_scoped_sync,
            local_scope_mask: if cfg.enable_scoped_sync
                && !matches!(
                    role,
                    NodeRoleKind::HilltopAnchor | NodeRoleKind::MicroAnchor
                ) {
                local_scope_mask
            } else {
                meshanthrope_core::iblt::ScopeMask64::ALL
            },
            is_concentrator: cfg.is_hilltop_concentrator(scenario, nd.id),
            sim: SimRuntimeHooks {
                sim_duration_ms: scenario.duration_ms,
                max_beacons_in_sim: per_node_cap.max(1) as u32,
                is_spammer,
                skip_join_pow: true,
            },
        };

        let validated_cfg = agent_cfg
            .into_validated()
            .expect("AnchorBeaconedSimAgent requires a validated AnchorAgentConfig");
        let mut inner = Box::new(PLACEHOLDER_AGENT);
        inner.reset_with_config(validated_cfg, RustCryptoProvider);
        Self {
            inner,
            allow_beacons,
        }
    }

    pub fn inner(
        &self,
    ) -> &AnchorBeaconedAgent<ANCHOR_MMR_CAPACITY, RustCryptoProvider, SIM_RECORD_ARENA_BYTES> {
        &self.inner
    }

    pub fn inner_mut(
        &mut self,
    ) -> &mut AnchorBeaconedAgent<ANCHOR_MMR_CAPACITY, RustCryptoProvider, SIM_RECORD_ARENA_BYTES>
    {
        &mut self.inner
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

    fn inspect_brain(&self) -> crate::agents::NodeBrainSnapshot {
        let store = self.inner.record_store();
        let st = store.stats();
        crate::agents::NodeBrainSnapshot {
            record_store_live: store.live_count() as u32,
            record_store_arena_used: store.arena_used() as u32,
            record_store_inserts: st.inserts,
            record_store_supersedes: st.supersedes,
            record_store_tombstones: st.tombstones,
            record_store_stale_rejects: st.stale_version_rejects,
            record_store_evictions_cap: st.evictions_capacity,
            record_store_evictions_arena: st.evictions_arena,
        }
    }
}
