//! Zero-Wildcard Quint-to-Core Deterministic Conformance Driver (`#![no_std]`, zero heap).
//!
//! Exposes `MeshNodeModel` wrapping real `meshanthrope-core` components (`MmrLog`,
//! `NegentropyStore`, `AirtimeBucket`, `AirtimeTokenBucket`, `SleepLockTable`, `WarmState`,
//! `ColdState`, `DeviceOwnerAcl`, `ConfigEpochFsm`, `RendezvousState`, `MicroAnchorProxyPolicy`,
//! `check_tx_legal`, `authorize_crypto_envelope`, `authorize_owner_command`, `restore_after_wake`),
//! stepped deterministically via the 1-to-1 `ConformanceAction` enum matching Quint's `ActionEvent`.
//!
//! Spec: `docs/09-formal-verification-and-quint-bridge.md` §1.2
//! Formal: `formal/quint/lora_reconcile.qnt` (`ActionEvent`, `NodeState`, `inv_all`)

use crate::boards::BoardTarget;
use crate::codec::{MsgType, SyncCursorReq};
use crate::crypto::{authorize_crypto_envelope, CipherSuite, ScopeTag};
use crate::discovery::{ChannelPlanConfig, ConfigEpochFsm, RendezvousPhase, RendezvousState};
use crate::dtn::{AirtimeBucket, Priority, DC_RESERVE_PCT, P2_UTIL_SUPPRESS_PCT};
use crate::identity::{
    authorize_owner_command, ControlAction, DeterministicTestVerifier, DeviceCert, DeviceId,
    DeviceIdentityState, DeviceOwnerAcl, OwnerControlCmd, OwnerId, OwnerRole,
};
use crate::persistence::{
    restore_after_wake, ColdState, TtlLeaseMeta, WakeKind, WarmState, WorkingCellLease,
    MAX_WORKING_CELL_TTL_S,
};
use crate::power::{apply_deep_sleep_amnesia, PowerState, SleepLockKind, SleepLockTable};
use crate::reconcile::{MicroAnchorProxyPolicy, MmrLog, NegentropyStore, NodeRoleKind, SyncItem};
use crate::regulatory::{
    check_tx_legal, default_eu868_buckets, default_us915_dwell_buckets, AirtimeTokenBucket,
    EuSubBand, RegProfile, RfTxRequest, SimRegime, UsMode, MAX_BEACON_AIRTIME_PERMILLE,
    MAX_US_FHSS_DWELL_MS, US_FHSS_NUM_CHANNELS,
};

pub const MAX_MODEL_NODES: usize = 8;
pub const MAX_MODEL_EVENTS: usize = 16;

/// 1-to-1 deterministic mirror of Quint `ActionEvent` (`formal/quint/lora_reconcile.qnt`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConformanceAction {
    ActInit,
    ActOriginateEvent {
        src: usize,
        ev_id: u32,
        scope: ScopeTag,
        is_p0: bool,
    },
    ActSyncViaNegentropy {
        src: usize,
        dst: usize,
    },
    ActMicroAnchorPull {
        src: usize,
        dst: usize,
    },
    ActMoveFerry {
        target_cell: usize,
    },
    ActTransmitQueuedFrame {
        node: usize,
        prio: Priority,
        ch: usize,
        toa_ms: u32,
        util_pct: u8,
    },
    ActAdvanceCrystalDrift {
        node: usize,
        elapsed_s: u32,
        ppm: u32,
    },
    ActRecoverOnDiscovery {
        node: usize,
    },
    ActPrepareConfigEpoch,
    ActCommitConfigEpoch,
    ActRollbackConfigEpoch,
    ActAcquireSleepLock {
        node: usize,
        lock_kind: SleepLockKind,
        ttl_ms: u32,
    },
    ActReleaseSleepLock {
        node: usize,
        lock_kind: SleepLockKind,
    },
    ActAdvanceSleepTimers {
        delta_ms: u32,
    },
    ActEnterDeepSleep {
        node: usize,
    },
    ActWakeFromDeepSleep {
        node: usize,
        rtc_valid: bool,
        elapsed_s: u32,
    },
    ActExpireWarmState {
        node: usize,
        elapsed_s: u32,
    },
    ActExecOwnerControl {
        node: usize,
        owner_idx: u8,
        is_device_spoof: bool,
        cmd_seq: u64,
        valid_sig: bool,
    },
    ActBridgeToMqtt {
        gw: usize,
        ev_id: u32,
    },
    ActStopGenerating,
    ActOverhearBundleSuppress {
        leaf: usize,
        anchor: usize,
        overheard_seq: u32,
    },
    ActAlligatorTimeoutFailover {
        node: usize,
        failed_anchor: usize,
        backup_anchor: usize,
    },
    ActOneWayRxProgress {
        leaf: usize,
        anchor: usize,
        bcast_seq: u32,
    },
    ActPowerDownColdBoot {
        node: usize,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConformanceLastTx {
    pub valid: bool,
    pub prio: Priority,
    pub util_at_tx_pct: u8,
    pub rem_dc_at_tx_pct: u8,
}

/// Deterministic single-node protocol model wrapping real `meshanthrope-core` modules.
pub struct MeshNodeModel {
    pub role: NodeRoleKind,
    pub is_repeater: bool,
    pub is_ferry: bool,
    pub is_micro_anchor: bool,
    pub emits_beacons: bool,
    pub mmr: MmrLog<32>,
    pub neg: NegentropyStore<32>,
    pub known_event_mask: u32,
    pub airtime_bucket: AirtimeBucket,
    pub eu_buckets: [AirtimeTokenBucket; 8],
    pub us_dwell_buckets: [AirtimeTokenBucket; 50],
    pub airtime_window_ms: u32,
    pub channel_dwell_ms: [u32; US_FHSS_NUM_CHANNELS as usize],
    pub last_tx: ConformanceLastTx,
    pub rendezvous: RendezvousState,
    pub config_fsm: ConfigEpochFsm,
    pub power_state: PowerState,
    pub sleep_locks: SleepLockTable<8>,
    pub cold: ColdState,
    pub warm: WarmState,
    pub rtc_valid: bool,
    pub rtc_armed: bool,
    pub volatile_neighbor_cache_valid: bool,
    pub uplink_ok_permille: u16,
    pub alligator_cooldown_s: u64,
    pub active_upstream: usize,
    pub leaf_cursor: u32,
    pub suppressed_sync_count: u32,
    pub rx_progress_count: u32,
    pub last_owner_cmd_seq: u64,
    pub held_scope_mask: u8,
    pub proxy_policy: Option<MicroAnchorProxyPolicy>,
    pub now_ms: u64,
    pub now_s: u64,
}

impl MeshNodeModel {
    pub fn new(node_idx: usize, role: NodeRoleKind) -> Self {
        let is_repeater = matches!(role, NodeRoleKind::HilltopAnchor);
        let is_ferry = matches!(role, NodeRoleKind::MobileFerry);
        let is_micro_anchor = matches!(role, NodeRoleKind::MicroAnchor);
        let emits_beacons = is_repeater;
        let dev_id = DeviceId([(node_idx as u8).saturating_add(1); 32]);
        let alice = OwnerId([0xA1; 32]);
        let bob = OwnerId([0xB2; 32]);

        let mut acl = DeviceOwnerAcl::new(1);
        let _ = acl.add_owner(&dev_id, alice, OwnerRole::Admin);
        if node_idx == 3 {
            // L2 has co-owner bob
            let _ = acl.add_owner(&dev_id, bob, OwnerRole::Admin);
        }
        // Keep acl_epoch deterministic at 1 after initial setup
        acl.acl_epoch = 1;

        let cold = ColdState {
            device_id: dev_id,
            device_cert: DeviceCert {
                device_id: dev_id,
                issuer_id: [0x99; 32],
                hw_class: BoardTarget::XiaoNrf52840Sx1262,
                valid_from_s: 0,
                valid_until_s: 1_000_000,
                serial_hash: [node_idx as u8; 8],
                cert_sig: [0; 64],
            },
            owner_acl: acl,
            board_profile: BoardTarget::XiaoNrf52840Sx1262,
            trust_roots: [[0x99; 32], [0; 32], [0; 32], [0; 32]],
            min_allowed_suite: CipherSuite::X25519ChaCha20Poly1305,
            monotonic_reboot_epoch: 1,
            config_epoch_floor: 1,
        };

        let mut warm = WarmState::empty();
        if is_repeater || is_micro_anchor {
            warm.cached_working_cell = Some(WorkingCellLease {
                cell_id: node_idx as u32 + 1,
                working_freq_hz: 906_875_000,
                epoch: 1,
                meta: TtlLeaseMeta {
                    issued_at_s: 0,
                    ttl_s: MAX_WORKING_CELL_TTL_S,
                },
            });
        }

        let initial_plan = ChannelPlanConfig {
            epoch: 1,
            rf: RfTxRequest {
                profile: RegProfile::Us915(UsMode::Fhss50Ch),
                freq_hz: 906_875_000,
                bw_khz: 125,
                toa_ms: 62,
                tx_power_dbm: 22,
                antenna_gain_dbd: 0,
                hop_channels: 50,
            },
            grace_sec: 300,
        };

        Self {
            role,
            is_repeater,
            is_ferry,
            is_micro_anchor,
            emits_beacons,
            mmr: MmrLog::new(node_idx as u32 + 1),
            neg: NegentropyStore::new(),
            known_event_mask: 0,
            airtime_bucket: AirtimeBucket::new(20_000),
            eu_buckets: default_eu868_buckets(),
            us_dwell_buckets: default_us915_dwell_buckets(),
            airtime_window_ms: 0,
            channel_dwell_ms: [0u32; US_FHSS_NUM_CHANNELS as usize],
            last_tx: ConformanceLastTx {
                valid: false,
                prio: Priority::P1Standard,
                util_at_tx_pct: 0,
                rem_dc_at_tx_pct: 100,
            },
            rendezvous: RendezvousState::new(is_repeater || is_micro_anchor),
            config_fsm: ConfigEpochFsm::new(initial_plan),
            power_state: if is_repeater {
                PowerState::Active
            } else if is_micro_anchor {
                PowerState::WarmSleep
            } else if node_idx == 5 {
                PowerState::PowerDown
            } else {
                PowerState::DeepSleep
            },
            sleep_locks: SleepLockTable::new(),
            cold,
            warm,
            rtc_valid: is_repeater || is_micro_anchor,
            rtc_armed: node_idx != 5,
            volatile_neighbor_cache_valid: is_repeater || is_micro_anchor,
            uplink_ok_permille: 750,
            alligator_cooldown_s: 0,
            active_upstream: if is_micro_anchor { 1 } else { 0 },
            leaf_cursor: 0,
            suppressed_sync_count: 0,
            rx_progress_count: 0,
            last_owner_cmd_seq: 0,
            held_scope_mask: if is_repeater || is_ferry || is_micro_anchor {
                0
            } else {
                0b111
            },
            proxy_policy: if is_micro_anchor {
                Some(MicroAnchorProxyPolicy::new_micro_anchor(
                    node_idx as u32 + 1,
                    2,
                ))
            } else {
                None
            },
            now_ms: 0,
            now_s: 0,
        }
    }

    pub fn is_low_power(&self) -> bool {
        self.power_state.is_low_power()
    }

    pub fn warm_cache_valid(&self) -> bool {
        self.rtc_valid && self.warm.has_valid_working_lease()
    }

    pub fn warm_lease_ttl_s(&self) -> u32 {
        if !self.rtc_valid {
            return 0;
        }
        match &self.warm.cached_working_cell {
            Some(c) => c.meta.remaining_ttl_s(self.rtc_valid, self.now_s),
            None => 0,
        }
    }

    pub fn active_plan_epoch(&self) -> u16 {
        self.config_fsm.active_plan.epoch
    }

    pub fn pending_plan_epoch(&self) -> i32 {
        match &self.config_fsm.pending_plan {
            Some(p) => p.epoch as i32,
            None => -1,
        }
    }
}

/// Multi-node deterministic conformance cluster mirroring Quint's `lora_reconcile.qnt` state.
/// Node indices: `0=R1, 1=R2, 2=L1, 3=L2, 4=L3, 5=L4, 6=F1, 7=M1`.
pub struct MeshConformanceCluster {
    pub clock_s: u64,
    pub nodes: [MeshNodeModel; MAX_MODEL_NODES],
    pub ferry_at_cell: usize,
    pub stopped_generating: bool,
    pub global_committed_mask: u32,
    pub event_scopes: [Option<ScopeTag>; MAX_MODEL_EVENTS],
    pub mqtt_bridged_mask: u32,
    pub total_mesh_beacon_ms_per_min: u32,
}

impl MeshConformanceCluster {
    pub fn new() -> Self {
        Self {
            clock_s: 0,
            nodes: [
                MeshNodeModel::new(0, NodeRoleKind::HilltopAnchor), // R1
                MeshNodeModel::new(1, NodeRoleKind::HilltopAnchor), // R2
                MeshNodeModel::new(2, NodeRoleKind::BatteryLeaf),   // L1
                MeshNodeModel::new(3, NodeRoleKind::BatteryLeaf),   // L2
                MeshNodeModel::new(4, NodeRoleKind::BatteryLeaf),   // L3
                MeshNodeModel::new(5, NodeRoleKind::BatteryLeaf),   // L4 (shadowed, 1-hop via M1)
                MeshNodeModel::new(6, NodeRoleKind::MobileFerry),   // F1
                MeshNodeModel::new(7, NodeRoleKind::MicroAnchor),   // M1 (1-hop unicast proxy)
            ],
            ferry_at_cell: 0,
            stopped_generating: false,
            global_committed_mask: 0,
            event_scopes: [None; MAX_MODEL_EVENTS],
            mqtt_bridged_mask: 0,
            total_mesh_beacon_ms_per_min: 248,
        }
    }

    pub fn step(
        &mut self,
        action: ConformanceAction,
        hasher: &impl crate::identity::CryptoHash,
    ) -> Result<(), &'static str> {
        match action {
            ConformanceAction::ActInit => {
                *self = Self::new();
                Ok(())
            }
            ConformanceAction::ActOriginateEvent {
                src,
                ev_id,
                scope,
                is_p0: _,
            } => {
                if src >= MAX_MODEL_NODES || ev_id == 0 || (ev_id as usize) >= MAX_MODEL_EVENTS {
                    return Err("invalid originate params");
                }
                if self.stopped_generating {
                    return Err("already stopped generating");
                }
                let bit = 1u32 << ev_id;
                let item = SyncItem {
                    ts_delta_ms: (self.clock_s as u32).saturating_mul(10) + ev_id,
                    id: [ev_id as u8; 16],
                };
                self.nodes[src].mmr.append(item, hasher);
                self.nodes[src].neg.insert(item);
                self.nodes[src].known_event_mask |= bit;
                self.global_committed_mask |= bit;
                self.event_scopes[ev_id as usize] = Some(scope);
                self.clock_s = self.clock_s.saturating_add(1);
                Ok(())
            }
            ConformanceAction::ActSyncViaNegentropy { src, dst } => {
                if src >= MAX_MODEL_NODES || dst >= MAX_MODEL_NODES {
                    return Err("invalid node index");
                }
                if self.nodes[src].is_micro_anchor || self.nodes[dst].is_micro_anchor {
                    return Err("micro-anchor must use ActMicroAnchorPull");
                }
                let src_mask = self.nodes[src].known_event_mask;
                let dst_mask = self.nodes[dst].known_event_mask;
                let delta_mask = src_mask & !dst_mask;
                self.nodes[dst].known_event_mask |= delta_mask;
                // Sync items into dst NegentropyStore
                let src_items_len = self.nodes[src].neg.len();
                let mut tmp = [SyncItem::EMPTY; 32];
                let slice = self.nodes[src].neg.as_slice();
                let n = src_items_len.min(32);
                tmp[..n].copy_from_slice(&slice[..n]);
                let mut i = 0;
                while i < n {
                    self.nodes[dst].neg.insert(tmp[i]);
                    i += 1;
                }
                self.clock_s = self.clock_s.saturating_add(1);
                Ok(())
            }
            ConformanceAction::ActMicroAnchorPull { src, dst } => {
                if src >= MAX_MODEL_NODES || dst >= MAX_MODEL_NODES {
                    return Err("invalid node index");
                }
                if self.nodes[src].is_micro_anchor == self.nodes[dst].is_micro_anchor {
                    return Err("micro-anchor chaining or missing micro-anchor endpoint");
                }
                if self.nodes[src].is_ferry || self.nodes[dst].is_ferry {
                    return Err("ferry cannot use micro-anchor pull");
                }
                if matches!(
                    self.nodes[src].power_state,
                    PowerState::DeepSleep | PowerState::PowerDown
                ) || matches!(
                    self.nodes[dst].power_state,
                    PowerState::DeepSleep | PowerState::PowerDown
                ) {
                    return Err("endpoint in deep sleep");
                }
                let (ma_idx, peer_idx) = if self.nodes[dst].is_micro_anchor {
                    (dst, src)
                } else {
                    (src, dst)
                };
                let policy = self.nodes[ma_idx]
                    .proxy_policy
                    .ok_or("missing MicroAnchorProxyPolicy")?;
                let cursor = SyncCursorReq {
                    cell_id: 2,
                    last_seq: self.nodes[peer_idx].mmr.head_seq,
                    mmr_tip_trunc: self.nodes[peer_idx].mmr.mmr_tip_trunc(),
                };
                policy
                    .validate_unicast_pull(
                        self.nodes[peer_idx].role,
                        0,
                        MsgType::SyncCursorReq,
                        false,
                        Some(&cursor),
                    )
                    .map_err(|_| "MicroAnchorProxyPolicy rejected pull")?;

                let src_mask = self.nodes[src].known_event_mask;
                let dst_mask = self.nodes[dst].known_event_mask;
                let delta_mask = src_mask & !dst_mask;
                self.nodes[dst].known_event_mask |= delta_mask;
                let src_items_len = self.nodes[src].neg.len();
                let mut tmp = [SyncItem::EMPTY; 32];
                let slice = self.nodes[src].neg.as_slice();
                let n = src_items_len.min(32);
                tmp[..n].copy_from_slice(&slice[..n]);
                let mut i = 0;
                while i < n {
                    self.nodes[dst].neg.insert(tmp[i]);
                    i += 1;
                }
                self.clock_s = self.clock_s.saturating_add(1);
                Ok(())
            }
            ConformanceAction::ActMoveFerry { target_cell } => {
                if target_cell >= 2 {
                    return Err("target_cell must be R1(0) or R2(1)");
                }
                self.ferry_at_cell = target_cell;
                self.clock_s = self.clock_s.saturating_add(1);
                Ok(())
            }
            ConformanceAction::ActTransmitQueuedFrame {
                node,
                prio,
                ch,
                toa_ms,
                util_pct,
            } => {
                if node >= MAX_MODEL_NODES || ch >= US_FHSS_NUM_CHANNELS as usize {
                    return Err("invalid tx params");
                }
                let nd = &mut self.nodes[node];
                let is_p2 = matches!(prio, Priority::P2Backfill);
                if is_p2 && util_pct >= P2_UTIL_SUPPRESS_PCT {
                    return Err("P2 suppressed at util >= 40%");
                }
                let rem_dc_after =
                    ((20_000u32.saturating_sub(nd.airtime_window_ms + toa_ms)) * 100) / 20_000;
                if is_p2 && rem_dc_after < DC_RESERVE_PCT {
                    return Err("P2 suppressed at rem_dc < 30%");
                }
                let freq_hz = 902_300_000u32 + (ch as u32) * 200_000;
                check_tx_legal(
                    SimRegime::Us915,
                    freq_hz,
                    ch,
                    US_FHSS_NUM_CHANNELS,
                    125,
                    (toa_ms as u64).saturating_mul(1_000),
                    2200,
                    0,
                    util_pct,
                    is_p2,
                    &mut nd.eu_buckets,
                    &mut nd.us_dwell_buckets,
                )
                .map_err(|_| "check_tx_legal rejected TX")?;

                if !nd.airtime_bucket.admit(prio, toa_ms, util_pct) {
                    return Err("airtime bucket rejected TX");
                }
                nd.airtime_window_ms = nd.airtime_window_ms.saturating_add(toa_ms);
                nd.channel_dwell_ms[ch] = nd.channel_dwell_ms[ch].saturating_add(toa_ms);
                if nd.channel_dwell_ms[ch] > MAX_US_FHSS_DWELL_MS {
                    return Err("US915 dwell exceeded");
                }
                nd.last_tx = ConformanceLastTx {
                    valid: true,
                    prio,
                    util_at_tx_pct: util_pct,
                    rem_dc_at_tx_pct: rem_dc_after as u8,
                };
                self.clock_s = self.clock_s.saturating_add(1);
                Ok(())
            }
            ConformanceAction::ActAdvanceCrystalDrift {
                node,
                elapsed_s,
                ppm,
            } => {
                if node >= MAX_MODEL_NODES {
                    return Err("invalid node");
                }
                self.clock_s = self.clock_s.saturating_add(elapsed_s as u64);
                let nd = &mut self.nodes[node];
                nd.now_s = nd.now_s.saturating_add(elapsed_s as u64);
                nd.rendezvous.advance_crystal_drift(elapsed_s, ppm);
                nd.warm.reap_expired(nd.rtc_valid, nd.now_s);
                if !nd.warm_cache_valid()
                    && nd.rendezvous.phase == RendezvousPhase::LocalWorkingSlot
                {
                    nd.rendezvous.phase = RendezvousPhase::SyncLostFallback;
                }
                let warm_ok = nd.warm_cache_valid();
                nd.power_state = nd.sleep_locks.evaluate_power_state(
                    nd.now_ms,
                    nd.is_repeater,
                    warm_ok,
                    nd.rtc_armed,
                );
                if matches!(
                    nd.power_state,
                    PowerState::DeepSleep | PowerState::PowerDown
                ) {
                    nd.volatile_neighbor_cache_valid = false;
                    apply_deep_sleep_amnesia(&mut nd.warm);
                }
                Ok(())
            }
            ConformanceAction::ActRecoverOnDiscovery { node } => {
                if node >= MAX_MODEL_NODES {
                    return Err("invalid node");
                }
                let rep_epoch = self.nodes[0].active_plan_epoch();
                self.clock_s = self.clock_s.saturating_add(1);
                let nd = &mut self.nodes[node];
                nd.rtc_valid = true;
                nd.rtc_armed = true;
                nd.volatile_neighbor_cache_valid = true;
                nd.uplink_ok_permille = 750;
                nd.alligator_cooldown_s = 0;
                nd.rendezvous.record_beacon_lock(1, rep_epoch);
                nd.config_fsm.active_plan.epoch = rep_epoch;
                nd.warm.cached_working_cell = Some(WorkingCellLease {
                    cell_id: 1,
                    working_freq_hz: 906_875_000,
                    epoch: rep_epoch,
                    meta: TtlLeaseMeta {
                        issued_at_s: nd.now_s,
                        ttl_s: MAX_WORKING_CELL_TTL_S,
                    },
                });
                let warm_ok = nd.warm_cache_valid();
                nd.power_state = nd.sleep_locks.evaluate_power_state(
                    nd.now_ms,
                    nd.is_repeater,
                    warm_ok,
                    nd.rtc_armed,
                );
                Ok(())
            }
            ConformanceAction::ActPrepareConfigEpoch => {
                let next_epoch = self.nodes[0].active_plan_epoch().saturating_add(1);
                self.clock_s = self.clock_s.saturating_add(1);
                for r in 0..2 {
                    let next_plan = ChannelPlanConfig {
                        epoch: next_epoch,
                        rf: self.nodes[r].config_fsm.active_plan.rf,
                        grace_sec: 300,
                    };
                    self.nodes[r]
                        .config_fsm
                        .stage_plan(next_plan, self.clock_s.saturating_mul(1_000))
                        .map_err(|_| "stage_plan failed")?;
                }
                Ok(())
            }
            ConformanceAction::ActCommitConfigEpoch => {
                self.clock_s = self.clock_s.saturating_add(1);
                for r in 0..2 {
                    let now_ms = self.clock_s.saturating_mul(1_000);
                    self.nodes[r]
                        .config_fsm
                        .enter_trial(now_ms)
                        .map_err(|_| "enter_trial failed")?;
                    self.nodes[r]
                        .config_fsm
                        .confirm_commit()
                        .map_err(|_| "confirm_commit failed")?;
                }
                Ok(())
            }
            ConformanceAction::ActRollbackConfigEpoch => {
                let cur_epoch = self.nodes[0].active_plan_epoch();
                self.clock_s = self.clock_s.saturating_add(1);
                for r_node in self.nodes.iter_mut().take(2) {
                    r_node.config_fsm.pending_plan = None;
                    r_node.config_fsm.prev_plan = None;
                    r_node.config_fsm.state = crate::discovery::ConfigEpochPhase::ActiveEpoch;
                }
                for l_node in self.nodes.iter_mut().skip(2) {
                    if l_node.config_fsm.active_plan.epoch > cur_epoch {
                        l_node.config_fsm.active_plan.epoch = cur_epoch;
                    }
                }
                Ok(())
            }
            ConformanceAction::ActAcquireSleepLock {
                node,
                lock_kind,
                ttl_ms,
            } => {
                if node >= MAX_MODEL_NODES {
                    return Err("invalid node");
                }
                self.clock_s = self.clock_s.saturating_add(1);
                let nd = &mut self.nodes[node];
                nd.sleep_locks
                    .acquire(lock_kind, nd.now_ms, ttl_ms, false)
                    .map_err(|_| "acquire sleep lock failed")?;
                nd.volatile_neighbor_cache_valid = true;
                let warm_ok = nd.warm_cache_valid();
                nd.power_state = nd.sleep_locks.evaluate_power_state(
                    nd.now_ms,
                    nd.is_repeater,
                    warm_ok,
                    nd.rtc_armed,
                );
                Ok(())
            }
            ConformanceAction::ActReleaseSleepLock { node, lock_kind } => {
                if node >= MAX_MODEL_NODES {
                    return Err("invalid node");
                }
                self.clock_s = self.clock_s.saturating_add(1);
                let nd = &mut self.nodes[node];
                nd.sleep_locks
                    .release(lock_kind)
                    .map_err(|_| "release sleep lock failed")?;
                let warm_ok = nd.warm_cache_valid();
                nd.power_state = nd.sleep_locks.evaluate_power_state(
                    nd.now_ms,
                    nd.is_repeater,
                    warm_ok,
                    nd.rtc_armed,
                );
                if matches!(
                    nd.power_state,
                    PowerState::DeepSleep | PowerState::PowerDown
                ) {
                    nd.volatile_neighbor_cache_valid = false;
                    apply_deep_sleep_amnesia(&mut nd.warm);
                }
                Ok(())
            }
            ConformanceAction::ActAdvanceSleepTimers { delta_ms } => {
                self.clock_s = self.clock_s.saturating_add(1);
                for nd in &mut self.nodes {
                    nd.now_ms = nd.now_ms.saturating_add(delta_ms as u64);
                    if !nd.is_repeater && nd.sleep_locks.active_count() > 0 {
                        let warm_ok = nd.warm_cache_valid();
                        nd.power_state = nd.sleep_locks.evaluate_power_state(
                            nd.now_ms,
                            nd.is_repeater,
                            warm_ok,
                            nd.rtc_armed,
                        );
                        if matches!(
                            nd.power_state,
                            PowerState::DeepSleep | PowerState::PowerDown
                        ) {
                            nd.volatile_neighbor_cache_valid = false;
                            apply_deep_sleep_amnesia(&mut nd.warm);
                        }
                    }
                }
                Ok(())
            }
            ConformanceAction::ActEnterDeepSleep { node } => {
                if node >= MAX_MODEL_NODES {
                    return Err("invalid node");
                }
                self.clock_s = self.clock_s.saturating_add(1);
                let nd = &mut self.nodes[node];
                if nd.sleep_locks.active_count() > 0 {
                    return Err("cannot enter deep sleep while locks held");
                }
                nd.power_state = PowerState::DeepSleep;
                nd.volatile_neighbor_cache_valid = false;
                apply_deep_sleep_amnesia(&mut nd.warm);
                Ok(())
            }
            ConformanceAction::ActWakeFromDeepSleep {
                node,
                rtc_valid,
                elapsed_s,
            } => {
                if node >= MAX_MODEL_NODES {
                    return Err("invalid node");
                }
                self.clock_s = self.clock_s.saturating_add(elapsed_s as u64);
                let nd = &mut self.nodes[node];
                nd.now_s = nd.now_s.saturating_add(elapsed_s as u64);
                nd.rtc_valid = rtc_valid;
                nd.rtc_armed = rtc_valid;
                nd.rendezvous.advance_crystal_drift(elapsed_s, 50);
                let rec = restore_after_wake(
                    &mut nd.cold,
                    &mut nd.warm,
                    WakeKind::DeepSleepWake,
                    rtc_valid,
                    nd.now_s,
                );
                if !rec.warm_working_valid || nd.rendezvous.drift_accum_ms > 62 {
                    nd.rendezvous.phase = RendezvousPhase::UnkeyedDiscovery;
                }
                let wake_lock = if nd.rendezvous.phase == RendezvousPhase::LocalWorkingSlot {
                    SleepLockKind::RadioRxWindow
                } else {
                    SleepLockKind::DiscoveryDwell
                };
                nd.sleep_locks
                    .acquire(wake_lock, nd.now_ms, 1_000, false)
                    .map_err(|_| "wake lock acquire failed")?;
                let warm_ok = nd.warm_cache_valid();
                nd.power_state = nd.sleep_locks.evaluate_power_state(
                    nd.now_ms,
                    nd.is_repeater,
                    warm_ok,
                    nd.rtc_armed,
                );
                nd.volatile_neighbor_cache_valid = false;
                Ok(())
            }
            ConformanceAction::ActExpireWarmState { node, elapsed_s } => {
                if node >= MAX_MODEL_NODES {
                    return Err("invalid node");
                }
                self.clock_s = self.clock_s.saturating_add(elapsed_s as u64);
                let nd = &mut self.nodes[node];
                nd.now_s = nd.now_s.saturating_add(elapsed_s as u64);
                nd.warm.reap_expired(nd.rtc_valid, nd.now_s);
                if !nd.warm_cache_valid()
                    && nd.rendezvous.phase == RendezvousPhase::LocalWorkingSlot
                {
                    nd.rendezvous.phase = RendezvousPhase::UnkeyedDiscovery;
                }
                let warm_ok = nd.warm_cache_valid();
                nd.power_state = nd.sleep_locks.evaluate_power_state(
                    nd.now_ms,
                    nd.is_repeater,
                    warm_ok,
                    nd.rtc_armed,
                );
                if matches!(
                    nd.power_state,
                    PowerState::DeepSleep | PowerState::PowerDown
                ) {
                    nd.volatile_neighbor_cache_valid = false;
                    apply_deep_sleep_amnesia(&mut nd.warm);
                }
                Ok(())
            }
            ConformanceAction::ActExecOwnerControl {
                node,
                owner_idx,
                is_device_spoof,
                cmd_seq,
                valid_sig,
            } => {
                if node >= MAX_MODEL_NODES {
                    return Err("invalid node");
                }
                self.clock_s = self.clock_s.saturating_add(1);
                let nd = &mut self.nodes[node];
                let owner_id = if is_device_spoof {
                    OwnerId(nd.cold.device_id.0)
                } else {
                    match owner_idx {
                        0 => OwnerId([0xA1; 32]),
                        1 => OwnerId([0xB2; 32]),
                        _ => OwnerId([0xEE; 32]),
                    }
                };
                let mut cmd = OwnerControlCmd {
                    target_device: nd.cold.device_id,
                    owner_id,
                    acl_epoch: nd.cold.owner_acl.acl_epoch,
                    cmd_seq,
                    scope_id: 1,
                    issued_at_s: nd.now_s,
                    ttl_s: 60,
                    action: ControlAction::StatusPing,
                    sig: [0; 64],
                };
                if valid_sig {
                    cmd.sig = DeterministicTestVerifier::sign(&owner_id.0, &cmd.canonical_body());
                }
                let mut id_state = DeviceIdentityState {
                    device_id: nd.cold.device_id,
                    cert_valid: true,
                    owner_acl: nd.cold.owner_acl,
                };
                if authorize_owner_command(
                    &cmd,
                    &[],
                    &mut id_state,
                    nd.now_s,
                    &DeterministicTestVerifier,
                )
                .is_ok()
                {
                    nd.cold.owner_acl = id_state.owner_acl;
                    if cmd_seq > nd.last_owner_cmd_seq {
                        nd.last_owner_cmd_seq = cmd_seq;
                    }
                }
                Ok(())
            }
            ConformanceAction::ActBridgeToMqtt { gw, ev_id } => {
                if gw >= 2 || ev_id == 0 || (ev_id as usize) >= MAX_MODEL_EVENTS {
                    return Err("invalid bridge params");
                }
                let scope = self.event_scopes[ev_id as usize].ok_or("unknown event scope")?;
                let auth = authorize_crypto_envelope(
                    true,
                    ScopeTag::GlobalBackhaul as u32,
                    scope as u32,
                    CipherSuite::X25519ChaCha20Poly1305 as u8,
                );
                if auth.is_none() || !scope.allows_mqtt_egress() {
                    return Err("scope barred from MQTT");
                }
                self.mqtt_bridged_mask |= 1u32 << ev_id;
                self.clock_s = self.clock_s.saturating_add(1);
                Ok(())
            }
            ConformanceAction::ActStopGenerating => {
                self.stopped_generating = true;
                self.clock_s = self.clock_s.saturating_add(1);
                Ok(())
            }
            ConformanceAction::ActOverhearBundleSuppress {
                leaf,
                anchor,
                overheard_seq,
            } => {
                if leaf >= MAX_MODEL_NODES || anchor >= MAX_MODEL_NODES {
                    return Err("invalid node");
                }
                let anchor_mask = self.nodes[anchor].known_event_mask;
                let nd = &mut self.nodes[leaf];
                if overheard_seq <= nd.leaf_cursor {
                    return Err("overheard_seq must advance leaf_cursor");
                }
                nd.leaf_cursor = overheard_seq;
                nd.suppressed_sync_count = nd.suppressed_sync_count.saturating_add(1);
                nd.known_event_mask |= anchor_mask;
                let mut tmp = [SyncItem::EMPTY; 32];
                let slice = self.nodes[anchor].neg.as_slice();
                let n = slice.len().min(32);
                tmp[..n].copy_from_slice(&slice[..n]);
                let mut i = 0;
                while i < n {
                    self.nodes[leaf].neg.insert(tmp[i]);
                    i += 1;
                }
                self.clock_s = self.clock_s.saturating_add(1);
                Ok(())
            }
            ConformanceAction::ActAlligatorTimeoutFailover {
                node,
                failed_anchor,
                backup_anchor,
            } => {
                if node >= MAX_MODEL_NODES
                    || failed_anchor >= 2
                    || backup_anchor >= 2
                    || failed_anchor == backup_anchor
                {
                    return Err("invalid alligator failover params");
                }
                let cur_clock = self.clock_s;
                let nd = &mut self.nodes[node];
                let next_ewma = (nd.uplink_ok_permille / 2).max(50);
                nd.uplink_ok_permille = next_ewma;
                if next_ewma < 350 {
                    nd.alligator_cooldown_s = cur_clock.saturating_add(30);
                    nd.active_upstream = backup_anchor;
                }
                self.clock_s = cur_clock.saturating_add(1);
                Ok(())
            }
            ConformanceAction::ActOneWayRxProgress {
                leaf,
                anchor,
                bcast_seq,
            } => {
                if leaf >= MAX_MODEL_NODES || anchor >= MAX_MODEL_NODES {
                    return Err("invalid node");
                }
                let anchor_mask = self.nodes[anchor].known_event_mask;
                let nd = &mut self.nodes[leaf];
                if bcast_seq <= nd.leaf_cursor {
                    return Err("bcast_seq must advance leaf_cursor");
                }
                nd.leaf_cursor = bcast_seq;
                nd.rx_progress_count = nd.rx_progress_count.saturating_add(1);
                nd.known_event_mask |= anchor_mask;
                let mut tmp = [SyncItem::EMPTY; 32];
                let slice = self.nodes[anchor].neg.as_slice();
                let n = slice.len().min(32);
                tmp[..n].copy_from_slice(&slice[..n]);
                let mut i = 0;
                while i < n {
                    self.nodes[leaf].neg.insert(tmp[i]);
                    i += 1;
                }
                self.clock_s = self.clock_s.saturating_add(1);
                Ok(())
            }
            ConformanceAction::ActPowerDownColdBoot { node } => {
                if node >= MAX_MODEL_NODES {
                    return Err("invalid node");
                }
                self.clock_s = self.clock_s.saturating_add(1);
                let nd = &mut self.nodes[node];
                if nd.is_repeater || nd.power_state != PowerState::PowerDown {
                    return Err("node must be non-repeater in PowerDown");
                }
                let rec = restore_after_wake(
                    &mut nd.cold,
                    &mut nd.warm,
                    WakeKind::PowerDownColdBoot,
                    false,
                    nd.now_s,
                );
                nd.rtc_valid = false;
                nd.rtc_armed = false;
                nd.rendezvous.force_discovery_reset();
                nd.rendezvous.phase = rec.next_phase;
                nd.sleep_locks
                    .acquire(SleepLockKind::DiscoveryDwell, nd.now_ms, 1_000, false)
                    .map_err(|_| "cold boot lock acquire failed")?;
                let warm_ok = nd.warm_cache_valid();
                nd.power_state = nd.sleep_locks.evaluate_power_state(
                    nd.now_ms,
                    nd.is_repeater,
                    warm_ok,
                    nd.rtc_armed,
                );
                nd.volatile_neighbor_cache_valid = false;
                Ok(())
            }
        }
    }

    pub fn verify_beacon_airtime_under_half_pct(&self) -> bool {
        self.total_mesh_beacon_ms_per_min <= (60_000 * MAX_BEACON_AIRTIME_PERMILLE) / 1_000
    }
}

impl Default for MeshConformanceCluster {
    fn default() -> Self {
        Self::new()
    }
}

// Re-export EuSubBand just to confirm regulatory linkage
#[allow(dead_code)]
const _EU_CHECK: EuSubBand = EuSubBand::H1_7;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conformance_cluster_executes_key_actions() {
        let mut c = MeshConformanceCluster::new();
        assert!(c.verify_beacon_airtime_under_half_pct());
        c.step(
            ConformanceAction::ActOriginateEvent {
                src: 2,
                ev_id: 1,
                scope: ScopeTag::LocalOnly,
                is_p0: false,
            },
            &crate::identity::DeterministicTestHash,
        )
        .unwrap();
        assert!(c
            .step(
                ConformanceAction::ActBridgeToMqtt { gw: 0, ev_id: 1 },
                &crate::identity::DeterministicTestHash,
            )
            .is_err());

        c.step(
            ConformanceAction::ActAcquireSleepLock {
                node: 2,
                lock_kind: SleepLockKind::RadioTxActive,
                ttl_ms: 1000,
            },
            &crate::identity::DeterministicTestHash,
        )
        .unwrap();
        assert_eq!(c.nodes[2].power_state, PowerState::Active);
        c.step(
            ConformanceAction::ActReleaseSleepLock {
                node: 2,
                lock_kind: SleepLockKind::RadioTxActive,
            },
            &crate::identity::DeterministicTestHash,
        )
        .unwrap();
        assert!(c.nodes[2].is_low_power());

        // M1 (idx 7) is a non-beaconing, opaque MicroAnchor; L4 (idx 5) pulls/pushes via M1
        assert!(!c.nodes[7].emits_beacons);
        assert_eq!(c.nodes[7].held_scope_mask, 0);
        c.step(
            ConformanceAction::ActAcquireSleepLock {
                node: 5,
                lock_kind: SleepLockKind::RadioTxActive,
                ttl_ms: 1000,
            },
            &crate::identity::DeterministicTestHash,
        )
        .unwrap();
        c.step(
            ConformanceAction::ActOriginateEvent {
                src: 5,
                ev_id: 2,
                scope: ScopeTag::CellCluster,
                is_p0: false,
            },
            &crate::identity::DeterministicTestHash,
        )
        .unwrap();
        c.step(
            ConformanceAction::ActMicroAnchorPull { src: 5, dst: 7 },
            &crate::identity::DeterministicTestHash,
        )
        .unwrap();
        c.step(
            ConformanceAction::ActMicroAnchorPull { src: 7, dst: 1 },
            &crate::identity::DeterministicTestHash,
        )
        .unwrap();
        assert_ne!(c.nodes[1].known_event_mask & (1 << 2), 0);
        // MicroAnchor-to-MicroAnchor or Ferry-to-MicroAnchor rejected
        assert!(c
            .step(
                ConformanceAction::ActMicroAnchorPull { src: 7, dst: 7 },
                &crate::identity::DeterministicTestHash,
            )
            .is_err());
        assert!(c
            .step(
                ConformanceAction::ActMicroAnchorPull { src: 6, dst: 7 },
                &crate::identity::DeterministicTestHash,
            )
            .is_err());
    }
}
