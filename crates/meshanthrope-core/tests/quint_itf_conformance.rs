//! Strict Zero-Wildcard Quint-to-Core ITF Conformance Test.
//!
//! Three-Part Feature Rule Cross-References:
//! - Part 1 (Human Spec): `docs/09-formal-verification-and-quint-bridge.md`
//! - Part 2 (Formal Spec): `formal/quint/lora_reconcile.qnt` (`ActionEvent`, `NodeState`, `inv_all`)
//! - Part 3 (Core Driver): `crates/meshanthrope-core/src/conformance.rs` (`MeshConformanceCluster`, `ConformanceAction`)

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use meshanthrope_core::conformance::{ConformanceAction, MeshConformanceCluster, MAX_MODEL_EVENTS};
use meshanthrope_core::crypto::ScopeTag;
use meshanthrope_core::discovery::RendezvousPhase;
use meshanthrope_core::dtn::{Priority, DC_RESERVE_PCT, P2_UTIL_SUPPRESS_PCT};
use meshanthrope_core::power::{PowerState, SleepLockKind};
use meshanthrope_core::regulatory::{MAX_US_FHSS_DWELL_MS, US_FHSS_NUM_CHANNELS};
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
    let n = unwrap_int(v);
    u32::try_from(n).unwrap_or_else(|_| panic!("expected non-negative u32, got {n}"))
}

fn unwrap_u64(v: &Value) -> u64 {
    let n = unwrap_int(v);
    u64::try_from(n).unwrap_or_else(|_| panic!("expected non-negative u64, got {n}"))
}

fn unwrap_u8(v: &Value) -> u8 {
    let n = unwrap_int(v);
    u8::try_from(n).unwrap_or_else(|_| panic!("expected u8, got {n}"))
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

fn scope_mask_to_set(mask: u8) -> BTreeSet<u8> {
    let mut out = BTreeSet::new();
    if (mask & (1 << (ScopeTag::LocalOnly as u8))) != 0 {
        out.insert(ScopeTag::LocalOnly as u8);
    }
    if (mask & (1 << (ScopeTag::CellCluster as u8))) != 0 {
        out.insert(ScopeTag::CellCluster as u8);
    }
    if (mask & (1 << (ScopeTag::GlobalBackhaul as u8))) != 0 {
        out.insert(ScopeTag::GlobalBackhaul as u8);
    }
    out
}

fn assert_state_matches_quint(
    cluster: &MeshConformanceCluster,
    state: &serde_json::Map<String, Value>,
    step_idx: usize,
) {
    assert_eq!(
        cluster.clock_s,
        unwrap_u64(&state["clockS"]),
        "step {step_idx}: clockS mismatch"
    );
    assert_eq!(
        cluster.ferry_at_cell,
        decode_repeater_cell_idx(unwrap_str(&state["ferryAtCell"])),
        "step {step_idx}: ferryAtCell mismatch"
    );
    assert_eq!(
        cluster.stopped_generating,
        unwrap_bool(&state["quorumStoppedGenerating"]),
        "step {step_idx}: quorumStoppedGenerating mismatch"
    );
    assert_eq!(
        mask_to_event_set(cluster.global_committed_mask),
        decode_int_set(&state["globalCommittedEvents"]),
        "step {step_idx}: globalCommittedEvents mismatch"
    );
    assert_eq!(
        mask_to_event_set(cluster.mqtt_bridged_mask),
        decode_int_set(&state["mqttBridgedEvents"]),
        "step {step_idx}: mqttBridgedEvents mismatch"
    );
    assert_eq!(
        cluster.total_mesh_beacon_ms_per_min,
        unwrap_u32(&state["totalMeshBeaconMsPerMin"]),
        "step {step_idx}: totalMeshBeaconMsPerMin mismatch"
    );
    assert!(
        cluster.verify_beacon_airtime_under_half_pct(),
        "step {step_idx}: beacon airtime exceeded 0.5%"
    );

    let nodes_entries = unwrap_map_entries(&state["nodes"]);
    assert_eq!(
        nodes_entries.len(),
        ALL_NODE_IDS.len(),
        "step {step_idx}: unexpected node count"
    );

    for (k_val, n_val) in nodes_entries {
        let node_name = unwrap_str(k_val);
        let idx = decode_node_idx(node_name);
        let nd = &cluster.nodes[idx];
        let nst = n_val
            .as_object()
            .unwrap_or_else(|| panic!("step {step_idx} {node_name}: expected NodeState object"));

        assert_eq!(
            mask_to_event_set(nd.known_event_mask),
            decode_int_set(&nst["knownItems"]),
            "step {step_idx} {node_name}: knownItems mismatch"
        );
        assert_eq!(
            nd.rendezvous.phase,
            decode_rendezvous_phase(&nst["phase"]),
            "step {step_idx} {node_name}: phase mismatch"
        );
        assert_eq!(
            nd.active_plan_epoch() as i32,
            unwrap_int(&nst["activePlanEpoch"]) as i32,
            "step {step_idx} {node_name}: activePlanEpoch mismatch"
        );
        assert_eq!(
            nd.pending_plan_epoch(),
            unwrap_int(&nst["pendingPlanEpoch"]) as i32,
            "step {step_idx} {node_name}: pendingPlanEpoch mismatch"
        );
        assert_eq!(
            nd.rendezvous.drift_accum_ms,
            unwrap_u32(&nst["driftAccumMs"]),
            "step {step_idx} {node_name}: driftAccumMs mismatch"
        );
        assert_eq!(
            nd.airtime_window_ms,
            unwrap_u32(&nst["airtimeWindowMs"]),
            "step {step_idx} {node_name}: airtimeWindowMs mismatch"
        );

        let expected_dwell: BTreeMap<usize, u32> = unwrap_map_entries(&nst["channelDwellMs"])
            .into_iter()
            .map(|(ch_v, ms_v)| (usize::try_from(unwrap_int(ch_v)).unwrap(), unwrap_u32(ms_v)))
            .collect();
        for (ch, &actual_ms) in nd
            .channel_dwell_ms
            .iter()
            .enumerate()
            .take(US_FHSS_NUM_CHANNELS as usize)
        {
            let exp_ms = expected_dwell.get(&ch).copied().unwrap_or(0);
            assert_eq!(
                actual_ms, exp_ms,
                "step {step_idx} {node_name} ch {ch}: channelDwellMs mismatch"
            );
            assert!(
                actual_ms <= MAX_US_FHSS_DWELL_MS,
                "step {step_idx} {node_name} ch {ch}: US915 400 ms dwell exceeded"
            );
        }

        let expected_pwr = decode_power_state(&nst["powerState"]);
        assert_eq!(
            nd.power_state, expected_pwr,
            "step {step_idx} {node_name}: powerState mismatch"
        );
        assert_eq!(
            nd.is_low_power(),
            expected_pwr.is_low_power(),
            "step {step_idx} {node_name}: is_low_power() mismatch"
        );

        let expected_locks: BTreeSet<u8> = unwrap_map_entries(&nst["sleepLocks"])
            .into_iter()
            .map(|(lk_v, _ttl_v)| decode_sleep_lock_kind(lk_v) as u8)
            .collect();
        assert_eq!(
            nd.sleep_locks.active_count(),
            expected_locks.len(),
            "step {step_idx} {node_name}: active sleepLocks count mismatch"
        );
        for lk in ALL_SLEEP_LOCK_KINDS {
            assert_eq!(
                nd.sleep_locks.has_lock(lk),
                expected_locks.contains(&(lk as u8)),
                "step {step_idx} {node_name}: sleepLock {lk:?} presence mismatch"
            );
        }

        assert_eq!(
            nd.warm_cache_valid(),
            unwrap_bool(&nst["warmCacheValid"]),
            "step {step_idx} {node_name}: warmCacheValid mismatch"
        );
        assert_eq!(
            nd.warm_lease_ttl_s(),
            unwrap_u32(&nst["warmLeaseTtlS"]),
            "step {step_idx} {node_name}: warmLeaseTtlS mismatch"
        );
        assert_eq!(
            nd.rtc_valid,
            unwrap_bool(&nst["rtcValid"]),
            "step {step_idx} {node_name}: rtcValid mismatch"
        );
        assert_eq!(
            nd.rtc_armed,
            unwrap_bool(&nst["rtcArmed"]),
            "step {step_idx} {node_name}: rtcArmed mismatch"
        );
        assert_eq!(
            nd.volatile_neighbor_cache_valid,
            unwrap_bool(&nst["volatileNeighborCacheValid"]),
            "step {step_idx} {node_name}: volatileNeighborCacheValid mismatch"
        );
        assert_eq!(
            nd.cold.monotonic_reboot_epoch,
            unwrap_u32(&nst["rebootEpoch"]),
            "step {step_idx} {node_name}: rebootEpoch mismatch"
        );
        assert_eq!(
            nd.uplink_ok_permille,
            u16::try_from(unwrap_int(&nst["uplinkOkPermille"])).unwrap(),
            "step {step_idx} {node_name}: uplinkOkPermille mismatch"
        );
        assert_eq!(
            nd.alligator_cooldown_s,
            unwrap_u64(&nst["alligatorCooldown"]),
            "step {step_idx} {node_name}: alligatorCooldown mismatch"
        );
        assert_eq!(
            nd.active_upstream,
            decode_repeater_cell_idx(unwrap_str(&nst["activeUpstream"])),
            "step {step_idx} {node_name}: activeUpstream mismatch"
        );
        assert_eq!(
            nd.leaf_cursor,
            unwrap_u32(&nst["leafCursor"]),
            "step {step_idx} {node_name}: leafCursor mismatch"
        );
        assert_eq!(
            nd.suppressed_sync_count,
            unwrap_u32(&nst["suppressedSyncCount"]),
            "step {step_idx} {node_name}: suppressedSyncCount mismatch"
        );
        assert_eq!(
            nd.rx_progress_count,
            unwrap_u32(&nst["rxProgressCount"]),
            "step {step_idx} {node_name}: rxProgressCount mismatch"
        );
        assert_eq!(
            nd.cold.owner_acl.acl_epoch,
            unwrap_u64(&nst["ownerAclEpoch"]),
            "step {step_idx} {node_name}: ownerAclEpoch mismatch"
        );
        assert_eq!(
            nd.last_owner_cmd_seq,
            unwrap_u64(&nst["lastOwnerCmdSeq"]),
            "step {step_idx} {node_name}: lastOwnerCmdSeq mismatch"
        );

        let expected_keys: BTreeSet<u8> = unwrap_set(&nst["heldPayloadKeys"])
            .iter()
            .map(|k| decode_scope(k) as u8)
            .collect();
        assert_eq!(
            scope_mask_to_set(nd.held_scope_mask),
            expected_keys,
            "step {step_idx} {node_name}: heldPayloadKeys mismatch"
        );

        assert_eq!(
            nd.is_micro_anchor,
            unwrap_bool(&nst["isMicroAnchor"]),
            "step {step_idx} {node_name}: isMicroAnchor mismatch"
        );
        assert_eq!(
            nd.emits_beacons,
            unwrap_bool(&nst["emitsBeacons"]),
            "step {step_idx} {node_name}: emitsBeacons mismatch"
        );

        let last_tx = nst["lastTx"].as_object().unwrap();
        assert_eq!(
            nd.last_tx.valid,
            unwrap_bool(&last_tx["valid"]),
            "step {step_idx} {node_name}: lastTx.valid mismatch"
        );
        assert_eq!(
            nd.last_tx.prio,
            decode_priority(&last_tx["prio"]),
            "step {step_idx} {node_name}: lastTx.prio mismatch"
        );
        assert_eq!(
            nd.last_tx.util_at_tx_pct,
            unwrap_u8(&last_tx["utilAtTxPct"]),
            "step {step_idx} {node_name}: lastTx.utilAtTxPct mismatch"
        );
        assert_eq!(
            nd.last_tx.rem_dc_at_tx_pct,
            unwrap_u8(&last_tx["remDcAtTxPct"]),
            "step {step_idx} {node_name}: lastTx.remDcAtTxPct mismatch"
        );
        if nd.last_tx.valid && nd.last_tx.prio == Priority::P2Backfill {
            assert!(
                nd.last_tx.util_at_tx_pct < P2_UTIL_SUPPRESS_PCT,
                "step {step_idx} {node_name}: P2 storm violation util >= 40%"
            );
            assert!(
                nd.last_tx.rem_dc_at_tx_pct >= DC_RESERVE_PCT as u8,
                "step {step_idx} {node_name}: P2 storm violation rem_dc < 30%"
            );
        }
    }
}

#[test]
fn quint_itf_trace_replays_step_for_step_with_zero_wildcards() {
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
        "Quint ITF vars header drifted — update quint_itf_conformance.rs"
    );

    let states = root_obj["states"]
        .as_array()
        .expect("ITF states must be array");
    assert!(states.len() >= 2, "ITF trace must have >= 2 states");

    let mut cluster = MeshConformanceCluster::new();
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
        assert_eq!(
            st_keys, vars_expected,
            "state {idx} variable set drifted from EXPECTED_QUINT_VARS"
        );

        let action_tag = st_obj["lastAction"]["tag"]
            .as_str()
            .unwrap_or_else(|| panic!("state {idx} missing lastAction.tag"));
        seen_actions.insert(action_tag);

        let action = decode_last_action(&st_obj["lastAction"], idx);
        if idx == 0 {
            assert_eq!(
                action,
                ConformanceAction::ActInit,
                "state 0 must have ActInit"
            );
        }
        cluster
            .step(action, &meshanthrope_crypto::RustCryptoProvider)
            .unwrap_or_else(|err| panic!("step {idx} ({action_tag}) failed in core: {err}"));

        assert_state_matches_quint(&cluster, st_obj, idx);
    }

    assert_eq!(
        seen_actions.len(),
        24,
        "expected all 24 ActionEvent tags in ITF trace, got {seen_actions:?}"
    );
}
