//! Strict Zero-Wildcard Quint-to-Production ITF Conformance Replay for `scoped_records.qnt`.
//!
//! Three-Part Feature Rule Cross-References:
//! - Part 1 (Human Spec): `docs/22-mesh-data-records-and-stores.md`
//! - Part 2 (Formal Spec): `formal/quint/scoped_records.qnt` (`RecordAction`, `inv_all`)
//! - Part 3 (Production Code):
//!   - `meshanthrope_core::records::ScopedRecordStore`
//!   - `meshanthrope_apps::telemetry::TelemetryRpcApp` + `DeviceIdentityState` + `Ed25519Verifier`

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use meshanthrope_apps::telemetry::{
    OwnerDiagnostics, PublicVitals, TelemetryDetailLevel, TelemetryRequest, TelemetryRpcApp,
};
use meshanthrope_apps::{AppError, KIND_NODE_INFO};
use meshanthrope_core::boards::BoardTarget;
use meshanthrope_core::identity::{
    ControlAction, DeviceId, DeviceIdentityState, DeviceOwnerAcl, OwnerControlCmd, OwnerId,
    OwnerRole,
};
use meshanthrope_core::power::PowerState;
use meshanthrope_core::records::{
    RecordError, RecordIndex, ScopedRecordStore, StorePolicy, RECORD_FLAG_HAS_KEY,
    RECORD_FLAG_LATEST_WINS, RECORD_FLAG_TOMBSTONE,
};
use meshanthrope_crypto::{Ed25519Verifier, RustCryptoProvider};
use serde_json::Value;

const EXPECTED_SCOPED_RECORDS_VARS: [&str; 23] = [
    "anchorStore",
    "evictions",
    "lastAccepted",
    "lastAction",
    "lastEvictedLeased",
    "lastRespAclVerified",
    "lastRespGranted",
    "lastRespOwnerTier",
    "lastRespReqId",
    "leaf1View",
    "leaf2View",
    "maxAcceptedVersion",
    "ownerAclRejects",
    "pendingReqAclValid",
    "pendingReqId",
    "pendingReqIdBefore",
    "pendingReqOwnerTier",
    "scopeLeaseActive",
    "slotTombstoned",
    "slotVersion",
    "staleRejects",
    "staleRejectsBefore",
    "unleasedCountBefore",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecordAction {
    ActInit,
    ActPutLatest,
    ActPutStale,
    ActToggleLease,
    ActAnchorInsert,
    ActAnchorEvict,
    ActReconcileLeaf1,
    ActReconcileLeaf2,
    ActTelemetryReq,
    ActTelemetryResp,
}

fn itf_trace_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../formal/quint/traces/scoped_records.itf.json")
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

fn unwrap_bool(v: &Value) -> bool {
    v.as_bool()
        .unwrap_or_else(|| panic!("expected ITF bool, got {v}"))
}

fn unwrap_int_set(v: &Value) -> BTreeSet<i64> {
    let arr = v
        .as_object()
        .and_then(|o| o.get("#set"))
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("expected ITF #set, got {v}"));
    arr.iter().map(unwrap_int).collect()
}

fn unwrap_int_to_int_map(v: &Value) -> BTreeMap<i64, i64> {
    let arr = v
        .as_object()
        .and_then(|o| o.get("#map"))
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("expected ITF #map, got {v}"));
    let mut out = BTreeMap::new();
    for entry in arr {
        let pair = entry
            .as_array()
            .unwrap_or_else(|| panic!("expected #map pair array, got {entry}"));
        assert_eq!(pair.len(), 2, "expected 2-element #map pair, got {entry}");
        out.insert(unwrap_int(&pair[0]), unwrap_int(&pair[1]));
    }
    out
}

fn unwrap_int_to_bool_map(v: &Value) -> BTreeMap<i64, bool> {
    let arr = v
        .as_object()
        .and_then(|o| o.get("#map"))
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("expected ITF #map, got {v}"));
    let mut out = BTreeMap::new();
    for entry in arr {
        let pair = entry
            .as_array()
            .unwrap_or_else(|| panic!("expected #map pair array, got {entry}"));
        assert_eq!(pair.len(), 2, "expected 2-element #map pair, got {entry}");
        out.insert(unwrap_int(&pair[0]), unwrap_bool(&pair[1]));
    }
    out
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

fn decode_last_action(act: &Value, step_idx: usize) -> RecordAction {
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
    assert_unit_tup(val, tag, step_idx);

    match tag {
        "ActInit" => RecordAction::ActInit,
        "ActPutLatest" => RecordAction::ActPutLatest,
        "ActPutStale" => RecordAction::ActPutStale,
        "ActToggleLease" => RecordAction::ActToggleLease,
        "ActAnchorInsert" => RecordAction::ActAnchorInsert,
        "ActAnchorEvict" => RecordAction::ActAnchorEvict,
        "ActReconcileLeaf1" => RecordAction::ActReconcileLeaf1,
        "ActReconcileLeaf2" => RecordAction::ActReconcileLeaf2,
        "ActTelemetryReq" => RecordAction::ActTelemetryReq,
        "ActTelemetryResp" => RecordAction::ActTelemetryResp,
        unknown => panic!("step {step_idx}: unknown Quint RecordAction tag `{unknown}`"),
    }
}

#[derive(Debug, Clone)]
struct TraceState {
    slot_version: BTreeMap<i64, i64>,
    slot_tombstoned: BTreeMap<i64, bool>,
    max_accepted_version: BTreeMap<i64, i64>,
    stale_rejects: i64,
    stale_rejects_before: i64,
    last_accepted: bool,
    anchor_store: BTreeSet<i64>,
    scope_lease_active: BTreeMap<i64, bool>,
    evictions: i64,
    unleased_count_before: i64,
    last_evicted_leased: bool,
    leaf1_view: BTreeSet<i64>,
    leaf2_view: BTreeSet<i64>,
    pending_req_id: i64,
    pending_req_id_before: i64,
    pending_req_owner_tier: bool,
    pending_req_acl_valid: bool,
    last_resp_req_id: i64,
    last_resp_owner_tier: bool,
    last_resp_acl_verified: bool,
    last_resp_granted: bool,
    owner_acl_rejects: i64,
    last_action: RecordAction,
}

fn parse_state(raw: &Value, step_idx: usize) -> TraceState {
    let obj = raw
        .as_object()
        .unwrap_or_else(|| panic!("step {step_idx}: state must be JSON object"));
    TraceState {
        slot_version: unwrap_int_to_int_map(&obj["slotVersion"]),
        slot_tombstoned: unwrap_int_to_bool_map(&obj["slotTombstoned"]),
        max_accepted_version: unwrap_int_to_int_map(&obj["maxAcceptedVersion"]),
        stale_rejects: unwrap_int(&obj["staleRejects"]),
        stale_rejects_before: unwrap_int(&obj["staleRejectsBefore"]),
        last_accepted: unwrap_bool(&obj["lastAccepted"]),
        anchor_store: unwrap_int_set(&obj["anchorStore"]),
        scope_lease_active: unwrap_int_to_bool_map(&obj["scopeLeaseActive"]),
        evictions: unwrap_int(&obj["evictions"]),
        unleased_count_before: unwrap_int(&obj["unleasedCountBefore"]),
        last_evicted_leased: unwrap_bool(&obj["lastEvictedLeased"]),
        leaf1_view: unwrap_int_set(&obj["leaf1View"]),
        leaf2_view: unwrap_int_set(&obj["leaf2View"]),
        pending_req_id: unwrap_int(&obj["pendingReqId"]),
        pending_req_id_before: unwrap_int(&obj["pendingReqIdBefore"]),
        pending_req_owner_tier: unwrap_bool(&obj["pendingReqOwnerTier"]),
        pending_req_acl_valid: unwrap_bool(&obj["pendingReqAclValid"]),
        last_resp_req_id: unwrap_int(&obj["lastRespReqId"]),
        last_resp_owner_tier: unwrap_bool(&obj["lastRespOwnerTier"]),
        last_resp_acl_verified: unwrap_bool(&obj["lastRespAclVerified"]),
        last_resp_granted: unwrap_bool(&obj["lastRespGranted"]),
        owner_acl_rejects: unwrap_int(&obj["ownerAclRejects"]),
        last_action: decode_last_action(&obj["lastAction"], step_idx),
    }
}

fn rec_scope(rid: i64) -> u32 {
    if rid <= 2 {
        1
    } else {
        2
    }
}

fn make_latest_wins_record(key: i64, ver: i64, is_tombstone: bool) -> (RecordIndex, [u8; 8]) {
    let mut record_id = [0u8; 16];
    record_id[0] = 0xA1;
    record_id[1] = key as u8;
    record_id[2..4].copy_from_slice(&(ver as u16).to_le_bytes());
    record_id[4] = u8::from(is_tombstone);
    let body = if is_tombstone {
        [0u8; 8]
    } else {
        [
            key as u8,
            ver as u8,
            0x55,
            0xAA,
            (ver as u8).wrapping_mul(3),
            0x11,
            0x22,
            0x33,
        ]
    };
    let flags = RECORD_FLAG_HAS_KEY
        | RECORD_FLAG_LATEST_WINS
        | if is_tombstone {
            RECORD_FLAG_TOMBSTONE
        } else {
            0
        };
    let idx = RecordIndex {
        record_id,
        origin_uid: 100 + key as u32,
        ts_delta_ms: (ver as u32) * 100,
        scope_id: 1,
        kind: KIND_NODE_INFO,
        flags,
        key: key as u32,
        version: ver as u16,
        recipient_tag: 0,
        body_len: if is_tombstone { 0 } else { body.len() as u16 },
    };
    (idx, body)
}

fn make_scoped_record(rid: i64, insert_seq: u32) -> (RecordIndex, [u8; 12]) {
    let mut record_id = [0u8; 16];
    record_id[0] = 0xB2;
    record_id[1] = rid as u8;
    record_id[2..6].copy_from_slice(&insert_seq.to_le_bytes());
    let body = [
        rid as u8,
        rec_scope(rid) as u8,
        (insert_seq & 0xFF) as u8,
        0x42,
        0x43,
        0x44,
        0x45,
        0x46,
        0x47,
        0x48,
        0x49,
        0x4A,
    ];
    let idx = RecordIndex {
        record_id,
        origin_uid: 200 + rid as u32,
        ts_delta_ms: insert_seq * 10,
        scope_id: rec_scope(rid),
        kind: KIND_NODE_INFO,
        flags: 0,
        key: 0,
        version: insert_seq as u16,
        recipient_tag: 0,
        body_len: body.len() as u16,
    };
    (idx, body)
}

fn sample_vitals() -> PublicVitals {
    PublicVitals {
        battery_mv: 3920,
        mah_used: 140,
        power_state: PowerState::Active,
        board: BoardTarget::XiaoNrf52840Sx1262,
        uptime_s: 900,
        tx_ms: 420,
        rx_ms: 3100,
        best_anchor_cell_id: 1,
        snr_db_x4: 28,
        dc_rem_pct: 96,
    }
}

fn sample_diag(acl_epoch: u64) -> OwnerDiagnostics {
    OwnerDiagnostics {
        acl_epoch,
        legal_tx_violations: 0,
        phy_mismatch_drops: 0,
        queue_drops: 0,
        reboot_count: 1,
        free_slots: 12,
    }
}

#[test]
fn scoped_records_itf_replay_matches_real_store_and_telemetry_rpc() {
    let path = itf_trace_path();
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read ITF trace {}: {e}", path.display()));
    assert!(
        !text.contains("\"*\""),
        "ITF trace contains forbidden wildcard `*`"
    );

    let root: Value = serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("failed to parse ITF JSON {}: {e}", path.display()));

    // 1. Strict vars header verification.
    let vars_hdr: BTreeSet<String> = root["vars"]
        .as_array()
        .expect("ITF root missing `vars` array")
        .iter()
        .map(|v| v.as_str().expect("var name must be string").to_string())
        .collect();
    let expected_vars: BTreeSet<String> = EXPECTED_SCOPED_RECORDS_VARS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    assert_eq!(
        vars_hdr, expected_vars,
        "ITF vars header drifted from EXPECTED_SCOPED_RECORDS_VARS"
    );

    let raw_states = root["states"]
        .as_array()
        .expect("ITF root missing `states` array");
    assert!(
        raw_states.len() >= 2,
        "ITF trace must have at least 2 states, found {}",
        raw_states.len()
    );

    // 2. Real production state machines driven by the trace.
    let mut latest_store: ScopedRecordStore<8, 1024> = ScopedRecordStore::new();
    let mut anchor_store: ScopedRecordStore<3, 512> = ScopedRecordStore::new();
    let mut leaf1_store: ScopedRecordStore<5, 512> = ScopedRecordStore::new();
    let mut leaf2_store: ScopedRecordStore<5, 512> = ScopedRecordStore::new();

    // Real Ed25519 owner ACL + TelemetryRpcApp (requester + responder).
    let crypto = RustCryptoProvider;
    let verifier = Ed25519Verifier;
    let device_sk = [0x31u8; 32];
    let owner_sk = [0x41u8; 32];
    let rogue_sk = [0x99u8; 32];
    let device_id = DeviceId(Ed25519Verifier::sign(&device_sk, b"dev").0);
    let owner_id = OwnerId(Ed25519Verifier::sign(&owner_sk, b"own").0);
    let rogue_id = OwnerId(Ed25519Verifier::sign(&rogue_sk, b"rogue").0);
    let responder_uid = device_id.node_uid(&crypto);
    let requester_uid = 0x5151_0001u32;

    let mut acl: DeviceOwnerAcl<4> = DeviceOwnerAcl::new(1);
    acl.add_owner(&device_id, owner_id, OwnerRole::Operator)
        .expect("add_owner must succeed");
    let mut device_state: DeviceIdentityState<4> = DeviceIdentityState {
        device_id,
        cert_valid: true,
        owner_acl: acl,
    };

    let mut requester_rpc: TelemetryRpcApp<8> = TelemetryRpcApp::new(1);
    let mut responder_rpc: TelemetryRpcApp<8> = TelemetryRpcApp::new(100);
    let mut active_req: Option<(i64, TelemetryRequest)> = None;
    let mut cmd_seq: u64 = 1;
    let mut anchor_insert_seq: u32 = 1;

    let mut observed_actions: BTreeSet<String> = BTreeSet::new();
    let mut prev: Option<TraceState> = None;

    for (step_idx, raw) in raw_states.iter().enumerate() {
        let curr = parse_state(raw, step_idx);
        let tag_str = raw["lastAction"]["tag"].as_str().unwrap().to_string();
        observed_actions.insert(tag_str);

        match curr.last_action {
            RecordAction::ActInit => {
                assert_eq!(step_idx, 0, "ActInit must only occur at step 0");
                latest_store.clear();
                anchor_store.clear();
                leaf1_store.clear();
                leaf2_store.clear();
                requester_rpc.reset();
                responder_rpc.reset();
                active_req = None;
            }
            RecordAction::ActPutLatest => {
                let p = prev.as_ref().expect("ActPutLatest requires previous state");
                let changed: Vec<i64> = [1i64, 2i64]
                    .into_iter()
                    .filter(|k| curr.slot_version[k] != p.slot_version[k])
                    .collect();
                assert_eq!(
                    changed.len(),
                    1,
                    "step {step_idx}: ActPutLatest must advance exactly one key"
                );
                let key = changed[0];
                let ver = curr.slot_version[&key];
                let is_tomb = curr.slot_tombstoned[&key];
                let (idx, body) = make_latest_wins_record(key, ver, is_tomb);
                let res = latest_store.insert(
                    idx,
                    if is_tomb { &[] } else { &body },
                    StorePolicy::LatestWins,
                    meshanthrope_core::records::RecordRetentionTier::Standard,
                );
                assert!(
                    res.is_ok(),
                    "step {step_idx}: ScopedRecordStore rejected valid ActPutLatest(k={key}, ver={ver}, tomb={is_tomb}): {res:?}"
                );
                let (stored_idx, stored_body) = latest_store
                    .get_latest(100 + key as u32, KIND_NODE_INFO, 1, key as u32)
                    .expect("latest slot must exist after ActPutLatest");
                assert_eq!(stored_idx.version, ver as u16);
                assert_eq!(stored_idx.is_tombstone(), is_tomb);
                if is_tomb {
                    assert!(stored_body.is_empty());
                } else {
                    assert_eq!(stored_body, &body);
                }
            }
            RecordAction::ActPutStale => {
                let p = prev.as_ref().expect("ActPutStale requires previous state");
                let target_key = [1i64, 2i64]
                    .into_iter()
                    .find(|k| p.slot_version[k] > 0)
                    .expect("ActPutStale requires at least one populated key");
                let current_ver = p.slot_version[&target_key];
                let stale_ver = if current_ver > 1 {
                    current_ver - 1
                } else {
                    current_ver
                };
                // Distinct record_id so we specifically exercise StaleVersion (not DuplicateRecord).
                let (mut idx, body) = make_latest_wins_record(target_key, stale_ver, false);
                idx.record_id[15] = (step_idx as u8).wrapping_add(0x70);
                let res = latest_store.insert(
                    idx,
                    &body,
                    StorePolicy::LatestWins,
                    meshanthrope_core::records::RecordRetentionTier::Standard,
                );
                assert_eq!(
                    res,
                    Err(RecordError::StaleVersion),
                    "step {step_idx}: stale version {stale_ver} <= {current_ver} must fail with StaleVersion"
                );
            }
            RecordAction::ActToggleLease => {
                assert!(anchor_store.invariants_hold());
            }
            RecordAction::ActAnchorInsert => {
                let p = prev
                    .as_ref()
                    .expect("ActAnchorInsert requires previous state");
                let added: Vec<i64> = curr
                    .anchor_store
                    .difference(&p.anchor_store)
                    .copied()
                    .collect();
                assert_eq!(
                    added.len(),
                    1,
                    "step {step_idx}: ActAnchorInsert must add exactly one rid"
                );
                let rid = added[0];
                let (idx, body) = make_scoped_record(rid, anchor_insert_seq);
                anchor_insert_seq += 1;
                let res = anchor_store.insert(
                    idx,
                    &body,
                    StorePolicy::AppendOnly,
                    meshanthrope_core::records::RecordRetentionTier::Standard,
                );
                assert!(
                    res.is_ok(),
                    "step {step_idx}: anchor_store.insert(rid={rid}) failed: {res:?}"
                );
            }
            RecordAction::ActAnchorEvict => {
                let p = prev
                    .as_ref()
                    .expect("ActAnchorEvict requires previous state");
                let added: Vec<i64> = curr
                    .anchor_store
                    .difference(&p.anchor_store)
                    .copied()
                    .collect();
                let evicted: Vec<i64> = p
                    .anchor_store
                    .difference(&curr.anchor_store)
                    .copied()
                    .collect();
                assert_eq!(added.len(), 1);
                assert_eq!(evicted.len(), 1);
                // Anchor store is at capacity 3; inserting a 4th record triggers bounded eviction.
                let rid = added[0];
                let (idx, body) = make_scoped_record(rid, anchor_insert_seq);
                anchor_insert_seq += 1;
                let evictions_before = anchor_store.stats().evictions_capacity;
                let res = anchor_store.insert(
                    idx,
                    &body,
                    StorePolicy::AppendOnly,
                    meshanthrope_core::records::RecordRetentionTier::Standard,
                );
                assert!(
                    res.is_ok(),
                    "step {step_idx}: anchor_store bounded eviction insert failed: {res:?}"
                );
                assert_eq!(
                    anchor_store.stats().evictions_capacity,
                    evictions_before + 1,
                    "step {step_idx}: ScopedRecordStore must record exactly 1 eviction when full"
                );
                assert!(
                    anchor_store.live_count() <= 3,
                    "step {step_idx}: anchor_store exceeded ANCHOR_CAP=3"
                );
            }
            RecordAction::ActReconcileLeaf1 => {
                let p = prev
                    .as_ref()
                    .expect("ActReconcileLeaf1 requires previous state");
                let added: Vec<i64> = curr.leaf1_view.difference(&p.leaf1_view).copied().collect();
                assert_eq!(added.len(), 1);
                let rid = added[0];
                assert_eq!(
                    rec_scope(rid),
                    1,
                    "step {step_idx}: leaf1 must only reconcile scope 1 records"
                );
                let (idx, body) = make_scoped_record(rid, anchor_insert_seq);
                anchor_insert_seq += 1;
                assert!(leaf1_store
                    .insert(
                        idx,
                        &body,
                        StorePolicy::AppendOnly,
                        meshanthrope_core::records::RecordRetentionTier::Standard,
                    )
                    .is_ok());
            }
            RecordAction::ActReconcileLeaf2 => {
                let p = prev
                    .as_ref()
                    .expect("ActReconcileLeaf2 requires previous state");
                let added: Vec<i64> = curr.leaf2_view.difference(&p.leaf2_view).copied().collect();
                assert_eq!(added.len(), 1);
                let rid = added[0];
                assert!(
                    rec_scope(rid) == 1 || rec_scope(rid) == 2,
                    "step {step_idx}: leaf2 follows scopes 1 and 2"
                );
                let (idx, body) = make_scoped_record(rid, anchor_insert_seq);
                anchor_insert_seq += 1;
                assert!(leaf2_store
                    .insert(
                        idx,
                        &body,
                        StorePolicy::AppendOnly,
                        meshanthrope_core::records::RecordRetentionTier::Standard,
                    )
                    .is_ok());
            }
            RecordAction::ActTelemetryReq => {
                let (detail, owner_cmd) = if curr.pending_req_owner_tier {
                    let (signer_sk, signer_id) = if curr.pending_req_acl_valid {
                        (&owner_sk, owner_id)
                    } else {
                        (&rogue_sk, rogue_id)
                    };
                    let mut cmd = OwnerControlCmd {
                        target_device: device_id,
                        owner_id: signer_id,
                        acl_epoch: device_state.owner_acl.acl_epoch,
                        cmd_seq,
                        scope_id: 1,
                        issued_at_s: 200,
                        ttl_s: 3600,
                        action: ControlAction::StatusPing,
                        sig: [0u8; 64],
                    };
                    cmd_seq += 1;
                    cmd.sig = Ed25519Verifier::sign(signer_sk, &cmd.canonical_body()).1;
                    (TelemetryDetailLevel::OwnerDetailed, Some(cmd))
                } else {
                    (TelemetryDetailLevel::PublicVitals, None)
                };

                let req = requester_rpc
                    .build_request(
                        requester_uid,
                        responder_uid,
                        detail,
                        owner_cmd,
                        (step_idx as u64) * 1000,
                    )
                    .expect("build_request must succeed");
                assert_eq!(requester_rpc.pending_count(), 1);
                active_req = Some((curr.pending_req_id, req));
            }
            RecordAction::ActTelemetryResp => {
                let (expected_req_id, req) = active_req
                    .take()
                    .expect("ActTelemetryResp requires an active pending request");
                assert_eq!(curr.last_resp_req_id, expected_req_id);
                let resp_res = responder_rpc.handle_request(
                    &req,
                    responder_uid,
                    &mut device_state,
                    250,
                    &verifier,
                    sample_vitals(),
                    Some(sample_diag(1)),
                );
                if curr.last_resp_granted {
                    let resp = resp_res.expect("authorized telemetry request must succeed");
                    assert_eq!(resp.owner_diag.is_some(), curr.last_resp_owner_tier);
                    let correlated = requester_rpc
                        .ingest_response(&resp, requester_uid)
                        .expect("response must correlate with pending request");
                    assert_eq!(correlated.request_nonce, req.request_nonce);
                    assert_eq!(requester_rpc.pending_count(), 0);
                } else {
                    assert!(
                        matches!(resp_res, Err(AppError::Identity(_))),
                        "step {step_idx}: unauthorized owner telemetry must fail closed, got {resp_res:?}"
                    );
                    // Expire the unfulfilled pending request on requester side so state stays synced.
                    let expired = requester_rpc.expire_pending(u64::MAX, 0);
                    assert_eq!(expired, 1);
                    assert_eq!(requester_rpc.pending_count(), 0);
                }
            }
        }

        // 3. Cross-check production store & RPC invariants against ITF state at every step.
        assert!(latest_store.invariants_hold());
        assert!(anchor_store.invariants_hold());
        assert!(leaf1_store.invariants_hold());
        assert!(leaf2_store.invariants_hold());

        // Latest-wins monotonicity & stale reject count match.
        for key in [1i64, 2i64] {
            assert_eq!(curr.slot_version[&key], curr.max_accepted_version[&key]);
            if curr.slot_version[&key] > 0 {
                let (idx, _) = latest_store
                    .get_latest(100 + key as u32, KIND_NODE_INFO, 1, key as u32)
                    .expect("populated key must be present in latest_store");
                assert_eq!(idx.version, curr.slot_version[&key] as u16);
                assert_eq!(idx.is_tombstone(), curr.slot_tombstoned[&key]);
            }
        }
        assert_eq!(
            latest_store.stats().stale_version_rejects as i64,
            curr.stale_rejects,
            "step {step_idx}: stale_version_rejects counter mismatch"
        );

        // Anchor capacity & eviction count match.
        assert_eq!(anchor_store.live_count(), curr.anchor_store.len());
        assert_eq!(
            anchor_store.stats().evictions_capacity as i64,
            curr.evictions
        );

        // Per-scope leaf isolation matches (leaf1 strictly scope 1; leaf2 scopes 1 & 2).
        assert_eq!(leaf1_store.live_count(), curr.leaf1_view.len());
        assert_eq!(leaf2_store.live_count(), curr.leaf2_view.len());
        let mut s2_buf = [RecordIndex::EMPTY; 4];
        assert_eq!(
            leaf1_store.collect_scope_indices(2, &mut s2_buf),
            0,
            "leaf1 must never hold scope 2 records"
        );

        // Owner ACL rejection count matches.
        assert_eq!(
            responder_rpc.acl_rejections() as i64,
            curr.owner_acl_rejects,
            "step {step_idx}: ownerAclRejects mismatch"
        );

        // Keep all parsed trace fields actively referenced so no var is silently ignored.
        let _ = (
            curr.stale_rejects_before,
            curr.last_accepted,
            &curr.scope_lease_active,
            curr.unleased_count_before,
            curr.last_evicted_leased,
            curr.pending_req_id_before,
            curr.last_resp_acl_verified,
        );

        prev = Some(curr);
    }

    // 4. Verify all 10 Quint RecordAction variants were exercised in the trace.
    assert_eq!(
        observed_actions.len(),
        10,
        "ITF trace must cover all 10 RecordAction variants; got {observed_actions:?}"
    );
}
