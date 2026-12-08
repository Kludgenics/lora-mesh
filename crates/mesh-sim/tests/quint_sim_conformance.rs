//! Strict Zero-Wildcard Quint-to-Simulator ITF Conformance Test.
//!
//! Replays `formal/quint/traces/lora_reconcile.itf.json` step-by-step with zero-wildcard
//! `vars` and `lastAction` decoding across BOTH `meshanthrope_core::conformance::MeshConformanceCluster`
//! AND simulator-side `mesh_sim::radio::NodeRadioState` (`authorize_tx`, US915 FHSS dwell buckets,
//! `PowerState` / `SleepLockTable`, `BoardProfile` energy invariants).
//!
//! Three-Part Feature Rule Cross-References:
//! - Part 1 (Human Spec): `docs/09-formal-verification-and-quint-bridge.md` §1.2
//! - Part 2 (Formal Spec): `formal/quint/lora_reconcile.qnt` (`ActionEvent`, `NodeState`, `inv_all`)
//! - Part 3 (Sim & Core): `crates/mesh-sim/src/radio.rs` (`NodeRadioState`) and
//!   `crates/meshanthrope-core/src/conformance.rs` (`MeshConformanceCluster`)

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use mesh_sim::radio::{NodeRadioState, PhyPreset, RegionConfig};
use meshanthrope_core::boards::BoardTarget;
use meshanthrope_core::conformance::{ConformanceAction, MeshConformanceCluster, MAX_MODEL_EVENTS};
use meshanthrope_core::crypto::ScopeTag;
use meshanthrope_core::discovery::RendezvousPhase;
use meshanthrope_core::dtn::{Priority, DC_RESERVE_PCT, P2_UTIL_SUPPRESS_PCT};
use meshanthrope_core::persistence::{
    ColdState, TtlLeaseMeta, WorkingCellLease, MAX_WORKING_CELL_TTL_S,
};
use meshanthrope_core::power::{apply_deep_sleep_amnesia, PowerState, SleepLockKind};
use meshanthrope_core::regulatory::{
    MAX_US_FHSS_DWELL_MS, MAX_US_FHSS_DWELL_US, US_FHSS_NUM_CHANNELS,
};
use serde_json::Value;

const EXPECTED_QUINT_VARS: [&str; 11] = [
    "canHear",
    "clockS",
    "eventScopes",
    "ferryAtCell",
    "globalCommittedEvents",
    "lastAction",
    "mqttBridgedEvents",
    "nodes",
    "quorumStoppedGenerating",
    "region",
    "totalMeshBeaconMsPerMin",
];

const ALL_NODE_IDS: [&str; 8] = ["R1", "R2", "L1", "L2", "L3", "L4", "F1", "M1"];

const ALL_SLEEP_LOCK_KINDS: [SleepLockKind; 7] = [
    SleepLockKind::RadioTxActive,
    SleepLockKind::RadioRxWindow,
    SleepLockKind::DiscoveryDwell,
    SleepLockKind::CryptoHandshake,
    SleepLockKind::SramSessionRetention,
    SleepLockKind::CadWorArmed,
    SleepLockKind::PeripheralDisplayOrBle,
];

fn itf_trace_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../formal/quint/traces/lora_reconcile.itf.json")
}

fn unwrap_int(v: &Value) -> i64 {
    if let Some(n) = v.as_i64() {
        return n;
    }
    if let Some(obj) = v.as_object() {
        if let Some(s) = obj.get("#bigint").and_then(Value::as_str) {
            return s
                .parse::<i64>()
                .unwrap_or_else(|e| panic!("invalid ITF #bigint `{s}`: {e}"));
        }
    }
    panic!("expected ITF integer, got {v}");
}

fn unwrap_u32(v: &Value) -> u32 {
    u32::try_from(unwrap_int(v)).unwrap_or_else(|_| panic!("expected u32, got {v}"))
}

fn unwrap_u64(v: &Value) -> u64 {
    u64::try_from(unwrap_int(v)).unwrap_or_else(|_| panic!("expected u64, got {v}"))
}

fn unwrap_u8(v: &Value) -> u8 {
    u8::try_from(unwrap_int(v)).unwrap_or_else(|_| panic!("expected u8, got {v}"))
}

fn unwrap_str(v: &Value) -> &str {
    v.as_str()
        .unwrap_or_else(|| panic!("expected ITF string, got {v}"))
}

fn unwrap_bool(v: &Value) -> bool {
    v.as_bool()
        .unwrap_or_else(|| panic!("expected ITF bool, got {v}"))
}

fn unwrap_tag(v: &Value) -> &str {
    if let Some(s) = v.as_str() {
        return s;
    }
    v.as_object()
        .and_then(|o| o.get("tag"))
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("expected ITF sum tag, got {v}"))
}

fn unwrap_set(v: &Value) -> &[Value] {
    v.as_object()
        .and_then(|o| o.get("#set"))
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_else(|| panic!("expected ITF #set, got {v}"))
}

fn unwrap_map_entries(v: &Value) -> Vec<(&Value, &Value)> {
    let arr = v
        .as_object()
        .and_then(|o| o.get("#map"))
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("expected ITF #map, got {v}"));
    arr.iter()
        .map(|entry| {
            let pair = entry
                .as_array()
                .unwrap_or_else(|| panic!("expected #map pair array, got {entry}"));
            assert_eq!(pair.len(), 2, "expected 2-element #map pair, got {entry}");
            (&pair[0], &pair[1])
        })
        .collect()
}

fn decode_node_idx(node: &str) -> usize {
    match node {
        "R1" => 0,
        "R2" => 1,
        "L1" => 2,
        "L2" => 3,
        "L3" => 4,
        "L4" => 5,
        "F1" => 6,
        "M1" => 7,
        unknown => panic!("unknown Quint NodeId `{unknown}`"),
    }
}

fn decode_repeater_cell_idx(cell: &str) -> usize {
    match cell {
        "R1" => 0,
        "R2" => 1,
        unknown => panic!("unknown Quint repeater cell `{unknown}`"),
    }
}

fn decode_priority(v: &Value) -> Priority {
    match unwrap_tag(v) {
        "P0_SOS" => Priority::P0Sos,
        "P1_DeltaOrCoT" => Priority::P1Standard,
        "P2_TelemetryOrBackfill" => Priority::P2Backfill,
        unknown => panic!("unknown Quint Priority tag `{unknown}`"),
    }
}

fn decode_scope(v: &Value) -> ScopeTag {
    match unwrap_tag(v) {
        "LocalOnly" => ScopeTag::LocalOnly,
        "CellCluster" => ScopeTag::CellCluster,
        "GlobalBackhaul" => ScopeTag::GlobalBackhaul,
        unknown => panic!("unknown Quint ScopeTag `{unknown}`"),
    }
}

fn decode_sleep_lock_kind(v: &Value) -> SleepLockKind {
    match unwrap_tag(v) {
        "RadioTxActive" => SleepLockKind::RadioTxActive,
        "RadioRxWindow" => SleepLockKind::RadioRxWindow,
        "DiscoveryDwell" => SleepLockKind::DiscoveryDwell,
        "CryptoHandshake" => SleepLockKind::CryptoHandshake,
        "SramSessionRetention" => SleepLockKind::SramSessionRetention,
        "CadWorArmed" => SleepLockKind::CadWorArmed,
        "PeripheralDisplayOrBle" => SleepLockKind::PeripheralDisplayOrBle,
        unknown => panic!("unknown Quint SleepLockKind `{unknown}`"),
    }
}

fn decode_power_state(v: &Value) -> PowerState {
    match unwrap_tag(v) {
        "PowerDown" => PowerState::PowerDown,
        "DeepSleep" => PowerState::DeepSleep,
        "WarmSleep" => PowerState::WarmSleep,
        "Active" => PowerState::Active,
        unknown => panic!("unknown Quint PowerState `{unknown}`"),
    }
}

fn decode_rendezvous_phase(v: &Value) -> RendezvousPhase {
    match unwrap_tag(v) {
        "UnkeyedDiscovery" => RendezvousPhase::UnkeyedDiscovery,
        "LocalWorkingSlot" => RendezvousPhase::LocalWorkingSlot,
        "SyncLostFallback" => RendezvousPhase::SyncLostFallback,
        unknown => panic!("unknown Quint RendezvousPhase `{unknown}`"),
    }
}

fn decode_owner(owner: &str) -> (u8, bool) {
    match owner {
        "owner_alice" => (0, false),
        "owner_bob" => (1, false),
        "owner_mallory" => (2, false),
        unknown => panic!("unknown Quint owner `{unknown}`"),
    }
}

fn assert_unit_tup(val: &Value, action_tag: &str, step_idx: usize) {
    let tup = val
        .as_object()
        .and_then(|o| o.get("#tup"))
        .and_then(Value::as_array)
        .unwrap_or_else(|| {
            panic!("step {step_idx} {action_tag}: expected unit {{#tup: []}}, got {val}")
        });
    assert!(
        tup.is_empty(),
        "step {step_idx} {action_tag}: expected empty unit tuple, got {val}"
    );
}

fn decode_last_action(act: &Value, step_idx: usize) -> ConformanceAction {
    let obj = act
        .as_object()
        .unwrap_or_else(|| panic!("step {step_idx}: malformed lastAction {act}"));
    let tag = obj
        .get("tag")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("step {step_idx}: lastAction missing string `tag`: {act}"));
    let val = obj
        .get("value")
        .unwrap_or_else(|| panic!("step {step_idx}: lastAction missing `value`: {act}"));

    match tag {
        "ActInit" => {
            assert_unit_tup(val, tag, step_idx);
            ConformanceAction::ActInit
        }
        "ActOriginateEvent" => {
            let rec = val.as_object().unwrap();
            ConformanceAction::ActOriginateEvent {
                src: decode_node_idx(unwrap_str(&rec["src"])),
                ev_id: unwrap_u32(&rec["evId"]),
                scope: decode_scope(&rec["scope"]),
                is_p0: unwrap_bool(&rec["isP0"]),
            }
        }
        "ActSyncViaNegentropy" => {
            let rec = val.as_object().unwrap();
            ConformanceAction::ActSyncViaNegentropy {
                src: decode_node_idx(unwrap_str(&rec["src"])),
                dst: decode_node_idx(unwrap_str(&rec["dst"])),
            }
        }
        "ActMicroAnchorPull" => {
            let rec = val.as_object().unwrap();
            ConformanceAction::ActMicroAnchorPull {
                src: decode_node_idx(unwrap_str(&rec["src"])),
                dst: decode_node_idx(unwrap_str(&rec["dst"])),
            }
        }
        "ActMoveFerry" => {
            let rec = val.as_object().unwrap();
            ConformanceAction::ActMoveFerry {
                target_cell: decode_repeater_cell_idx(unwrap_str(&rec["targetCell"])),
            }
        }
        "ActTransmitQueuedFrame" => {
            let rec = val.as_object().unwrap();
            ConformanceAction::ActTransmitQueuedFrame {
                node: decode_node_idx(unwrap_str(&rec["node"])),
                prio: decode_priority(&rec["prio"]),
                ch: usize::try_from(unwrap_int(&rec["ch"])).unwrap(),
                toa_ms: unwrap_u32(&rec["toaMs"]),
                util_pct: unwrap_u8(&rec["utilPct"]),
            }
        }
        "ActAdvanceCrystalDrift" => {
            let rec = val.as_object().unwrap();
            ConformanceAction::ActAdvanceCrystalDrift {
                node: decode_node_idx(unwrap_str(&rec["node"])),
                elapsed_s: unwrap_u32(&rec["elapsedS"]),
                ppm: unwrap_u32(&rec["ppm"]),
            }
        }
        "ActRecoverOnDiscovery" => {
            let rec = val.as_object().unwrap();
            ConformanceAction::ActRecoverOnDiscovery {
                node: decode_node_idx(unwrap_str(&rec["node"])),
            }
        }
        "ActPrepareConfigEpoch" => {
            assert_unit_tup(val, tag, step_idx);
            ConformanceAction::ActPrepareConfigEpoch
        }
        "ActCommitConfigEpoch" => {
            assert_unit_tup(val, tag, step_idx);
            ConformanceAction::ActCommitConfigEpoch
        }
        "ActRollbackConfigEpoch" => {
            assert_unit_tup(val, tag, step_idx);
            ConformanceAction::ActRollbackConfigEpoch
        }
        "ActAcquireSleepLock" => {
            let rec = val.as_object().unwrap();
            ConformanceAction::ActAcquireSleepLock {
                node: decode_node_idx(unwrap_str(&rec["node"])),
                lock_kind: decode_sleep_lock_kind(&rec["lockKind"]),
                ttl_ms: unwrap_u32(&rec["ttlMs"]),
            }
        }
        "ActReleaseSleepLock" => {
            let rec = val.as_object().unwrap();
            ConformanceAction::ActReleaseSleepLock {
                node: decode_node_idx(unwrap_str(&rec["node"])),
                lock_kind: decode_sleep_lock_kind(&rec["lockKind"]),
            }
        }
        "ActAdvanceSleepTimers" => {
            let rec = val.as_object().unwrap();
            ConformanceAction::ActAdvanceSleepTimers {
                delta_ms: unwrap_u32(&rec["deltaMs"]),
            }
        }
        "ActEnterDeepSleep" => {
            let rec = val.as_object().unwrap();
            ConformanceAction::ActEnterDeepSleep {
                node: decode_node_idx(unwrap_str(&rec["node"])),
            }
        }
        "ActWakeFromDeepSleep" => {
            let rec = val.as_object().unwrap();
            ConformanceAction::ActWakeFromDeepSleep {
                node: decode_node_idx(unwrap_str(&rec["node"])),
                rtc_valid: unwrap_bool(&rec["rtcValid"]),
                elapsed_s: unwrap_u32(&rec["elapsedS"]),
            }
        }
        "ActExpireWarmState" => {
            let rec = val.as_object().unwrap();
            ConformanceAction::ActExpireWarmState {
                node: decode_node_idx(unwrap_str(&rec["node"])),
                elapsed_s: unwrap_u32(&rec["elapsedS"]),
            }
        }
        "ActExecOwnerControl" => {
            let rec = val.as_object().unwrap();
            let (owner_idx, is_device_spoof) = decode_owner(unwrap_str(&rec["owner"]));
            ConformanceAction::ActExecOwnerControl {
                node: decode_node_idx(unwrap_str(&rec["node"])),
                owner_idx,
                is_device_spoof,
                cmd_seq: unwrap_u64(&rec["cmdSeq"]),
                valid_sig: unwrap_bool(&rec["validSig"]),
            }
        }
        "ActBridgeToMqtt" => {
            let rec = val.as_object().unwrap();
            ConformanceAction::ActBridgeToMqtt {
                gw: decode_repeater_cell_idx(unwrap_str(&rec["gw"])),
                ev_id: unwrap_u32(&rec["evId"]),
            }
        }
        "ActStopGenerating" => {
            assert_unit_tup(val, tag, step_idx);
            ConformanceAction::ActStopGenerating
        }
        "ActOverhearBundleSuppress" => {
            let rec = val.as_object().unwrap();
            ConformanceAction::ActOverhearBundleSuppress {
                leaf: decode_node_idx(unwrap_str(&rec["leaf"])),
                anchor: decode_node_idx(unwrap_str(&rec["anchor"])),
                overheard_seq: unwrap_u32(&rec["overheardSeq"]),
            }
        }
        "ActAlligatorTimeoutFailover" => {
            let rec = val.as_object().unwrap();
            ConformanceAction::ActAlligatorTimeoutFailover {
                node: decode_node_idx(unwrap_str(&rec["node"])),
                failed_anchor: decode_repeater_cell_idx(unwrap_str(&rec["failedAnchor"])),
                backup_anchor: decode_repeater_cell_idx(unwrap_str(&rec["backupAnchor"])),
            }
        }
        "ActOneWayRxProgress" => {
            let rec = val.as_object().unwrap();
            ConformanceAction::ActOneWayRxProgress {
                leaf: decode_node_idx(unwrap_str(&rec["leaf"])),
                anchor: decode_node_idx(unwrap_str(&rec["anchor"])),
                bcast_seq: unwrap_u32(&rec["bcastSeq"]),
            }
        }
        "ActPowerDownColdBoot" => {
            let rec = val.as_object().unwrap();
            ConformanceAction::ActPowerDownColdBoot {
                node: decode_node_idx(unwrap_str(&rec["node"])),
            }
        }
        unknown_tag => panic!("step {step_idx}: unhandled Quint lastAction tag `{unknown_tag}`"),
    }
}

/// Simulator-side wrapper connecting `NodeRadioState::authorize_tx` + `BoardProfile` power checks
/// directly to Quint's 8-node cluster (`R1, R2, L1, L2, L3, L4, F1, M1`).
struct SimNodeConformanceHarness {
    cluster: MeshConformanceCluster,
    radios: [NodeRadioState; 8],
    colds: [ColdState; 8],
    node_now_ms: [u64; 8],
    node_now_s: [u64; 8],
}

impl SimNodeConformanceHarness {
    fn new() -> Self {
        let cluster = MeshConformanceCluster::new();
        let mut radios = [
            NodeRadioState::with_profile(BoardTarget::XiaoEsp32S3WioSx1262, true, 20), // R1
            NodeRadioState::with_profile(BoardTarget::XiaoEsp32S3WioSx1262, true, 20), // R2
            NodeRadioState::with_profile(BoardTarget::XiaoNrf52840Sx1262, false, 35),  // L1
            NodeRadioState::with_profile(BoardTarget::Rak4631WisBlock, false, 35),     // L2
            NodeRadioState::with_profile(BoardTarget::LilyGoTEcho, false, 40),         // L3
            NodeRadioState::with_profile(BoardTarget::XiaoNrf52840Sx1262, false, 50),  // L4
            NodeRadioState::with_profile(BoardTarget::LilyGoTBeam, false, 45),         // F1
            NodeRadioState::with_profile(BoardTarget::HeltecV3, true, 30),             // M1
        ];
        // Align `NodeRadioState` initial persistence/power defaults with Quint `Init`:
        // Repeaters (0,1) start Active + rtc_valid; MicroAnchor (7) starts WarmSleep + rtc_valid;
        // Battery leaves + Ferry (2..=6) start DeepSleep + rtc_valid=false.
        for (i, r) in radios.iter_mut().enumerate() {
            r.rtc_valid = cluster.nodes[i].rtc_valid;
            r.rtc_armed = cluster.nodes[i].rtc_armed;
            r.power_state = cluster.nodes[i].power_state;
        }
        let colds = std::array::from_fn(|i| cluster.nodes[i].cold);
        Self {
            cluster,
            radios,
            colds,
            node_now_ms: [0; 8],
            node_now_s: [0; 8],
        }
    }

    fn step(&mut self, action: ConformanceAction, step_idx: usize) {
        self.cluster
            .step(action, &meshanthrope_crypto::RustCryptoProvider)
            .unwrap_or_else(|e| panic!("step {step_idx} core failed: {e}"));

        match action {
            ConformanceAction::ActInit => {
                *self = Self::new();
            }
            ConformanceAction::ActTransmitQueuedFrame {
                node,
                prio,
                ch,
                toa_ms,
                util_pct,
            } => {
                // Wire directly through `mesh_sim::radio::NodeRadioState::authorize_tx`
                // using US915 50-ch 125 kHz FHSS (`EuDefFast`) matching Quint `US_FHSS_400MS`.
                let payload_bytes = if toa_ms <= 62 { 24 } else { 110 };
                self.radios[node].fhss_hop_cursor = ch;
                let is_p2 = matches!(prio, Priority::P2Backfill);
                let grant = self.radios[node]
                    .authorize_tx(
                        self.node_now_ms[node],
                        RegionConfig::Us915,
                        PhyPreset::EuDefFast,
                        payload_bytes,
                        22,
                        0.0,
                        util_pct,
                        is_p2,
                    )
                    .unwrap_or_else(|e| {
                        panic!("step {step_idx} node {node}: NodeRadioState::authorize_tx rejected legal Quint TX: {e:?}")
                    });
                assert_eq!(grant.subband_or_ch, ch);
                assert!(
                    self.radios[node].us_dwell_buckets[ch].used_airtime_us <= MAX_US_FHSS_DWELL_US,
                    "step {step_idx} node {node}: US915 dwell exceeded 400 ms"
                );
                self.radios[node].total_tx_ms += toa_ms as u64;
            }
            ConformanceAction::ActAcquireSleepLock {
                node,
                lock_kind,
                ttl_ms,
            } => {
                let is_rep = self.cluster.nodes[node].is_repeater;
                self.radios[node].acquire_lock(lock_kind, self.node_now_ms[node], ttl_ms, is_rep);
            }
            ConformanceAction::ActReleaseSleepLock { node, lock_kind } => {
                let is_rep = self.cluster.nodes[node].is_repeater;
                self.radios[node].release_lock(lock_kind, self.node_now_ms[node], is_rep);
            }
            ConformanceAction::ActAdvanceSleepTimers { delta_ms } => {
                for i in 0..ALL_NODE_IDS.len() {
                    self.node_now_ms[i] = self.node_now_ms[i].saturating_add(delta_ms as u64);
                    let is_rep = self.cluster.nodes[i].is_repeater;
                    if !is_rep && self.radios[i].sleep_locks.active_count() > 0 {
                        self.radios[i].advance_sleep_timers_at_s(
                            self.node_now_ms[i],
                            self.node_now_s[i],
                            is_rep,
                        );
                    }
                }
            }
            ConformanceAction::ActAdvanceCrystalDrift {
                node,
                elapsed_s,
                ppm,
            } => {
                self.node_now_s[node] = self.node_now_s[node].saturating_add(elapsed_s as u64);
                let is_rep = self.cluster.nodes[node].is_repeater;
                let r = &mut self.radios[node];
                r.rendezvous.advance_crystal_drift(elapsed_s, ppm);
                r.warm.reap_expired(r.rtc_valid, self.node_now_s[node]);
                if !(r.rtc_valid && r.warm.has_valid_working_lease())
                    && r.rendezvous.phase == RendezvousPhase::LocalWorkingSlot
                {
                    r.rendezvous.phase = RendezvousPhase::SyncLostFallback;
                }
                r.advance_sleep_timers_at_s(self.node_now_ms[node], self.node_now_s[node], is_rep);
            }
            ConformanceAction::ActRecoverOnDiscovery { node } => {
                let rep_epoch = self.cluster.nodes[0].active_plan_epoch();
                let is_rep = self.cluster.nodes[node].is_repeater;
                let r = &mut self.radios[node];
                r.rtc_valid = true;
                r.rtc_armed = true;
                r.rendezvous.record_beacon_lock(1, rep_epoch);
                r.warm.cached_working_cell = Some(WorkingCellLease {
                    cell_id: 1,
                    working_freq_hz: 906_875_000,
                    epoch: rep_epoch,
                    meta: TtlLeaseMeta {
                        issued_at_s: self.node_now_s[node],
                        ttl_s: MAX_WORKING_CELL_TTL_S,
                    },
                });
                r.advance_sleep_timers_at_s(self.node_now_ms[node], self.node_now_s[node], is_rep);
            }
            ConformanceAction::ActWakeFromDeepSleep {
                node,
                rtc_valid,
                elapsed_s,
            } => {
                self.node_now_s[node] = self.node_now_s[node].saturating_add(elapsed_s as u64);
                let is_rep = self.cluster.nodes[node].is_repeater;
                let r = &mut self.radios[node];
                r.rtc_valid = rtc_valid;
                r.rtc_armed = rtc_valid;
                r.rendezvous.advance_crystal_drift(elapsed_s, 50);
                r.wake_from_sleep_at_s(
                    &mut self.colds[node],
                    self.node_now_ms[node],
                    self.node_now_s[node],
                    is_rep,
                );
                if !(r.rtc_valid && r.warm.has_valid_working_lease())
                    || r.rendezvous.drift_accum_ms > 62
                {
                    r.rendezvous.phase = RendezvousPhase::UnkeyedDiscovery;
                }
                let wake_lock = if r.rendezvous.phase == RendezvousPhase::LocalWorkingSlot {
                    SleepLockKind::RadioRxWindow
                } else {
                    SleepLockKind::DiscoveryDwell
                };
                r.acquire_lock(wake_lock, self.node_now_ms[node], 1_000, is_rep);
            }
            ConformanceAction::ActExpireWarmState { node, elapsed_s } => {
                self.node_now_s[node] = self.node_now_s[node].saturating_add(elapsed_s as u64);
                let is_rep = self.cluster.nodes[node].is_repeater;
                let r = &mut self.radios[node];
                r.warm.reap_expired(r.rtc_valid, self.node_now_s[node]);
                if !(r.rtc_valid && r.warm.has_valid_working_lease())
                    && r.rendezvous.phase == RendezvousPhase::LocalWorkingSlot
                {
                    r.rendezvous.phase = RendezvousPhase::UnkeyedDiscovery;
                }
                r.advance_sleep_timers_at_s(self.node_now_ms[node], self.node_now_s[node], is_rep);
            }
            ConformanceAction::ActEnterDeepSleep { node } => {
                let is_rep = self.cluster.nodes[node].is_repeater;
                assert!(
                    self.radios[node].enter_deep_sleep(self.node_now_ms[node], is_rep),
                    "step {step_idx} node {node}: enter_deep_sleep rejected"
                );
                apply_deep_sleep_amnesia(&mut self.radios[node].warm);
            }
            ConformanceAction::ActPowerDownColdBoot { node } => {
                let is_rep = self.cluster.nodes[node].is_repeater;
                let r = &mut self.radios[node];
                assert_eq!(r.power_state, PowerState::PowerDown);
                r.rtc_valid = false;
                r.rtc_armed = false;
                r.rendezvous.force_discovery_reset();
                r.wake_from_sleep_at_s(
                    &mut self.colds[node],
                    self.node_now_ms[node],
                    self.node_now_s[node],
                    is_rep,
                );
                r.acquire_lock(
                    SleepLockKind::DiscoveryDwell,
                    self.node_now_ms[node],
                    1_000,
                    is_rep,
                );
            }
            ConformanceAction::ActOriginateEvent { .. }
            | ConformanceAction::ActSyncViaNegentropy { .. }
            | ConformanceAction::ActMicroAnchorPull { .. }
            | ConformanceAction::ActMoveFerry { .. }
            | ConformanceAction::ActPrepareConfigEpoch
            | ConformanceAction::ActCommitConfigEpoch
            | ConformanceAction::ActRollbackConfigEpoch
            | ConformanceAction::ActExecOwnerControl { .. }
            | ConformanceAction::ActBridgeToMqtt { .. }
            | ConformanceAction::ActStopGenerating
            | ConformanceAction::ActOverhearBundleSuppress { .. }
            | ConformanceAction::ActAlligatorTimeoutFailover { .. }
            | ConformanceAction::ActOneWayRxProgress { .. } => {}
        }
    }
}

fn mask_to_event_set(mask: u32) -> BTreeSet<u32> {
    let mut out = BTreeSet::new();
    for ev_id in 1..MAX_MODEL_EVENTS {
        if (mask & (1u32 << ev_id)) != 0 {
            out.insert(ev_id as u32);
        }
    }
    out
}

fn decode_int_set(v: &Value) -> BTreeSet<u32> {
    unwrap_set(v).iter().map(unwrap_u32).collect()
}

#[test]
fn quint_sim_itf_conformance_replay_zero_wildcards() {
    let raw = fs::read_to_string(itf_trace_path())
        .expect("failed to read formal/quint/traces/lora_reconcile.itf.json");
    let root: Value = serde_json::from_str(&raw).expect("failed to parse ITF JSON");
    let root_obj = root.as_object().expect("ITF root must be JSON object");

    let vars_actual: BTreeSet<&str> = root_obj["vars"]
        .as_array()
        .expect("ITF vars must be array")
        .iter()
        .map(unwrap_str)
        .collect();
    let vars_expected: BTreeSet<&str> = EXPECTED_QUINT_VARS.iter().copied().collect();
    assert_eq!(
        vars_actual, vars_expected,
        "Quint ITF vars header drifted — update quint_sim_conformance.rs"
    );

    let states = root_obj["states"]
        .as_array()
        .expect("ITF states must be array");
    assert!(states.len() >= 2, "ITF trace must have >= 2 states");

    let mut harness = SimNodeConformanceHarness::new();
    let mut seen_actions: BTreeSet<&str> = BTreeSet::new();

    for (idx, st_val) in states.iter().enumerate() {
        let st_obj = st_val
            .as_object()
            .unwrap_or_else(|| panic!("state {idx} must be JSON object"));
        let st_keys: BTreeSet<&str> = st_obj
            .keys()
            .map(String::as_str)
            .filter(|k| *k != "#meta")
            .collect();
        assert_eq!(st_keys, vars_expected, "state {idx} variable set drifted");

        let action_tag = st_obj["lastAction"]["tag"]
            .as_str()
            .unwrap_or_else(|| panic!("state {idx} missing lastAction.tag"));
        seen_actions.insert(action_tag);

        let action = decode_last_action(&st_obj["lastAction"], idx);
        harness.step(action, idx);

        // Verify cluster & simulator state parity
        assert_eq!(harness.cluster.clock_s, unwrap_u64(&st_obj["clockS"]));
        assert_eq!(
            harness.cluster.ferry_at_cell,
            decode_repeater_cell_idx(unwrap_str(&st_obj["ferryAtCell"]))
        );
        assert_eq!(
            harness.cluster.stopped_generating,
            unwrap_bool(&st_obj["quorumStoppedGenerating"])
        );
        assert_eq!(
            mask_to_event_set(harness.cluster.global_committed_mask),
            decode_int_set(&st_obj["globalCommittedEvents"])
        );
        assert_eq!(
            mask_to_event_set(harness.cluster.mqtt_bridged_mask),
            decode_int_set(&st_obj["mqttBridgedEvents"])
        );
        assert!(harness.cluster.verify_beacon_airtime_under_half_pct());

        let nodes_entries = unwrap_map_entries(&st_obj["nodes"]);
        assert_eq!(nodes_entries.len(), ALL_NODE_IDS.len());
        for (k_val, n_val) in nodes_entries {
            let node_name = unwrap_str(k_val);
            let node_i = decode_node_idx(node_name);
            let nd = &harness.cluster.nodes[node_i];
            let nst = n_val.as_object().unwrap();

            assert_eq!(
                mask_to_event_set(nd.known_event_mask),
                decode_int_set(&nst["knownItems"]),
                "step {idx} {node_name}: knownItems mismatch"
            );
            // Assert parity on BOTH core `MeshNodeModel` AND simulator `NodeRadioState`!
            let sim_r = &harness.radios[node_i];
            assert_eq!(
                nd.rendezvous.phase,
                decode_rendezvous_phase(&nst["phase"]),
                "step {idx} {node_name}: core phase mismatch"
            );
            assert_eq!(
                sim_r.rendezvous.phase,
                decode_rendezvous_phase(&nst["phase"]),
                "step {idx} {node_name}: sim radio phase mismatch"
            );
            assert_eq!(
                nd.power_state,
                decode_power_state(&nst["powerState"]),
                "step {idx} {node_name}: core powerState mismatch"
            );
            assert_eq!(
                sim_r.power_state,
                decode_power_state(&nst["powerState"]),
                "step {idx} {node_name}: sim radio powerState mismatch"
            );
            assert_eq!(
                nd.warm_cache_valid(),
                unwrap_bool(&nst["warmCacheValid"]),
                "step {idx} {node_name}: core warmCacheValid mismatch"
            );
            assert_eq!(
                sim_r.rtc_valid && sim_r.warm.has_valid_working_lease(),
                unwrap_bool(&nst["warmCacheValid"]),
                "step {idx} {node_name}: sim radio warmCacheValid mismatch"
            );
            assert_eq!(
                nd.warm_lease_ttl_s(),
                unwrap_u32(&nst["warmLeaseTtlS"]),
                "step {idx} {node_name}: warmLeaseTtlS mismatch"
            );

            // Check BoardProfile low-power quiescent draw < active RX draw
            let board_prof = sim_r.board.profile();
            assert!(
                (board_prof.warm_sleep_tenths_ua as u64)
                    < (board_prof.active_rx_tenths_ma as u64) * 1_000
            );

            // Verify simulator US915 FHSS channel dwell <= 400 ms on both core and `NodeRadioState`
            let expected_dwell: BTreeMap<usize, u32> = unwrap_map_entries(&nst["channelDwellMs"])
                .into_iter()
                .map(|(ch_v, ms_v)| (usize::try_from(unwrap_int(ch_v)).unwrap(), unwrap_u32(ms_v)))
                .collect();
            for (ch, &dwell_ms) in nd
                .channel_dwell_ms
                .iter()
                .enumerate()
                .take(US_FHSS_NUM_CHANNELS as usize)
            {
                let exp = expected_dwell.get(&ch).copied().unwrap_or(0);
                assert_eq!(dwell_ms, exp);
                assert!(dwell_ms <= MAX_US_FHSS_DWELL_MS);
                assert!(sim_r.us_dwell_buckets[ch].used_airtime_us <= MAX_US_FHSS_DWELL_US);
                if exp == 0 {
                    assert_eq!(sim_r.us_dwell_buckets[ch].used_airtime_us, 0);
                }
            }

            let expected_locks: BTreeSet<u8> = unwrap_map_entries(&nst["sleepLocks"])
                .into_iter()
                .map(|(lk_v, _)| decode_sleep_lock_kind(lk_v) as u8)
                .collect();
            for lk in ALL_SLEEP_LOCK_KINDS {
                let exp_held = expected_locks.contains(&(lk as u8));
                assert_eq!(
                    nd.sleep_locks.has_lock(lk),
                    exp_held,
                    "step {idx} {node_name}: core sleepLock {lk:?} mismatch"
                );
                assert_eq!(
                    sim_r.sleep_locks.has_lock(lk),
                    exp_held,
                    "step {idx} {node_name}: sim radio sleepLock {lk:?} mismatch"
                );
            }

            let last_tx = nst["lastTx"].as_object().unwrap();
            if unwrap_bool(&last_tx["valid"])
                && decode_priority(&last_tx["prio"]) == Priority::P2Backfill
            {
                assert!(unwrap_u8(&last_tx["utilAtTxPct"]) < P2_UTIL_SUPPRESS_PCT);
                assert!(unwrap_u8(&last_tx["remDcAtTxPct"]) >= DC_RESERVE_PCT as u8);
            }
        }
    }

    assert_eq!(
        seen_actions.len(),
        24,
        "expected all 24 ActionEvent tags in ITF trace, got {seen_actions:?}"
    );
}
