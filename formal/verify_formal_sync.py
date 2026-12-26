#!/usr/bin/env python3
"""Cross-tool formal verification sync gate (`AGENTS.md` §3.4, Stage 3).

Mechanically enforces:
1. Constant parity across `crates/meshanthrope-core` (Rust), `formal/quint/lora_reconcile.qnt`,
   and pre-scaled units in `formal/alloy/lora_regulatory_policy.als`.
2. Enum variant parity across `meshanthrope-core` (`EuSubBand`, `UsMode`, `Priority`,
   `HeaderProfile`, `CipherSuite`, `RendezvousPhase`, `PowerState`, `SleepLockKind`, `ScopeTag`)
   and Quint (`Priority`, `RendezvousPhase`, `PowerState`, `SleepLockKind`, `ScopeTag`).
3. Minimum Kani proof harness floor (`>= 18` harnesses in `crates/meshanthrope-core/src/kani_proofs.rs`).
4. Every `val inv_*` invariant in `lora_reconcile.qnt` is included in `inv_all`,
   and temporal liveness properties (`temporal prop_*`) are present.
5. Strict zero-wildcard ITF trace `vars` header, `test_itf_replay.py`, and Rust
   `quint_itf_conformance.rs` (`EXPECTED_QUINT_VARS` + all 20 `ActionEvent` tags, zero `_ =>` wildcards).
6. Live Alloy 6.2.0 execution verifying every `check` is UNSAT and every `run` witness is SAT.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORE_DIR = ROOT / "crates" / "meshanthrope-core" / "src"
CORE_CARGO_TOML = ROOT / "crates" / "meshanthrope-core" / "Cargo.toml"
RUST_ITF_CONFORMANCE = ROOT / "crates" / "meshanthrope-core" / "tests" / "quint_itf_conformance.rs"
NODE_AGENT_RUST_CONFORMANCE = (
    ROOT / "crates" / "meshanthrope-core" / "tests" / "node_agent_itf_conformance.rs"
)
SIM_ITF_CONFORMANCE = ROOT / "crates" / "mesh-sim" / "tests" / "quint_sim_conformance.rs"
QUINT_FILE = ROOT / "formal" / "quint" / "lora_reconcile.qnt"
NODE_AGENT_QUINT = ROOT / "formal" / "quint" / "node_agent.qnt"
MESHTASTIC_QUINT = ROOT / "formal" / "quint" / "meshtastic_forwarding.qnt"
MESHTASTIC_ITF = ROOT / "formal" / "quint" / "traces" / "meshtastic_forwarding.itf.json"
SCOPED_RECORDS_QUINT = ROOT / "formal" / "quint" / "scoped_records.qnt"
SCOPED_RECORDS_ITF = ROOT / "formal" / "quint" / "traces" / "scoped_records.itf.json"
SCOPED_RECORDS_RUST_ITF = (
    ROOT / "crates" / "meshanthrope-apps" / "tests" / "scoped_records_itf_conformance.rs"
)
EU868_DISCOVERY_QUINT = ROOT / "formal" / "quint" / "eu868_discovery.qnt"
EU868_DISCOVERY_ITF = ROOT / "formal" / "quint" / "traces" / "eu868_discovery.itf.json"
EU868_DISCOVERY_RUST_ITF = (
    ROOT / "crates" / "meshanthrope-core" / "tests" / "eu868_discovery_itf_conformance.rs"
)
MESHTASTIC_REPLAY = ROOT / "crates" / "meshtastic-forwarding" / "tests" / "transactional.rs"
MESHTASTIC_KANI = ROOT / "crates" / "meshtastic-forwarding" / "src" / "proofs.rs"
FORWARD_API_KANI = ROOT / "crates" / "mesh-forwarding-api" / "src" / "proofs.rs"
DEVICE_KANI = ROOT / "crates" / "meshanthrope-device" / "src" / "kani_proofs.rs"
SIM_SCORING_KANI = ROOT / "crates" / "mesh-sim-scoring" / "src" / "proofs.rs"
APPS_KANI = ROOT / "crates" / "meshanthrope-apps" / "src" / "kani_proofs.rs"
APPS_STATE_DIGEST_KANI = ROOT / "crates" / "meshanthrope-apps" / "src" / "state_digest.rs"
ITF_TRACE = ROOT / "formal" / "quint" / "traces" / "lora_reconcile.itf.json"
NODE_AGENT_ITF = ROOT / "formal" / "quint" / "traces" / "node_agent.itf.json"
ITF_REPLAY_PY = ROOT / "formal" / "quint" / "test_itf_replay.py"
ALLOY_TOPO = ROOT / "formal" / "alloy" / "lora_topology_and_bridge.als"
ALLOY_REG = ROOT / "formal" / "alloy" / "lora_regulatory_policy.als"
ALLOY_MESHTASTIC = ROOT / "formal" / "alloy" / "meshtastic_forwarding.als"
MESHTASTIC_ALLOY_COMMANDS = (
    "check RejectedKeepsWork", "check AcceptedMovesToOutbox", "check ResetClearsWork",
    "run AcceptedWitness", "run RejectWitness", "run ResetWitness",
)
MESHTASTIC_VARS = {
    "lastAction", "localDeliveries", "phase", "phaseBefore", "remaining", "sent", "sentBefore",
}

EXPECTED_SCOPED_RECORDS_VARS = {
    "slotVersion",
    "slotTombstoned",
    "maxAcceptedVersion",
    "staleRejects",
    "staleRejectsBefore",
    "lastAccepted",
    "anchorStore",
    "scopeLeaseActive",
    "evictions",
    "unleasedCountBefore",
    "lastEvictedLeased",
    "leaf1View",
    "leaf2View",
    "pendingReqId",
    "pendingReqIdBefore",
    "pendingReqOwnerTier",
    "pendingReqAclValid",
    "lastRespReqId",
    "lastRespOwnerTier",
    "lastRespAclVerified",
    "lastRespGranted",
    "ownerAclRejects",
    "lastAction",
}

EXPECTED_SCOPED_RECORDS_ACTIONS = {
    "ActInit",
    "ActPutLatest",
    "ActPutStale",
    "ActToggleLease",
    "ActAnchorInsert",
    "ActAnchorEvict",
    "ActReconcileLeaf1",
    "ActReconcileLeaf2",
    "ActTelemetryReq",
    "ActTelemetryResp",
}

EXPECTED_EU868_DISCOVERY_VARS = {
    "airAckFreq",
    "airAckHilltopIdx",
    "airAckRole",
    "hilltop0DelayMs",
    "hilltop0PendingAckFreq",
    "hilltop1DelayMs",
    "hilltop1PendingAckFreq",
    "lastAction",
    "leafHilltopVisible",
    "leafJoinReqFreq",
    "leafListenFreq",
    "leafMicroVisible",
    "leafScanAttempts",
    "leafSentJoinReq",
    "leafSolicitsMicro",
    "leafState",
    "microDelayMs",
    "microPendingAckFreq",
}

EXPECTED_EU868_DISCOVERY_ACTIONS = {
    "ActInit",
    "ActLeafScanDisc",
    "ActLeafScanWork",
    "ActHilltopRxJoinReq",
    "ActMicroRxJoinReq",
    "ActHilltopEmitJoinAck",
    "ActMicroSuppressJoinAck",
    "ActMicroEmitJoinAck",
    "ActLeafRxHilltopJoinAck",
    "ActLeafRxMicroJoinAck",
    "ActResetLeaf",
}

EXPECTED_CONSTANTS: dict[str, int] = {
    "MAX_INNER_MTU": 237,
    "MAX_US_FHSS_DWELL_MS": 400,
    "US_FHSS_NUM_CHANNELS": 50,
    "MAX_BEACON_AIRTIME_PERMILLE": 5,
    "P2_UTIL_SUPPRESS_PCT": 40,
    "DC_RESERVE_PCT": 30,
    "PER_PUBKEY_QUOTA": 4,
    "P0_PER_PUBKEY_QUOTA": 2,
}

EXPECTED_QUINT_VARS = {
    "clockS",
    "region",
    "nodes",
    "canHear",
    "ferryAtCell",
    "quorumStoppedGenerating",
    "globalCommittedEvents",
    "eventScopes",
    "mqttBridgedEvents",
    "totalMeshBeaconMsPerMin",
    "lastAction",
}

EXPECTED_ACTION_TAGS = {
    "ActInit",
    "ActOriginateEvent",
    "ActSyncViaNegentropy",
    "ActMicroAnchorPull",
    "ActMoveFerry",
    "ActTransmitQueuedFrame",
    "ActAdvanceCrystalDrift",
    "ActRecoverOnDiscovery",
    "ActPrepareConfigEpoch",
    "ActCommitConfigEpoch",
    "ActRollbackConfigEpoch",
    "ActAcquireSleepLock",
    "ActReleaseSleepLock",
    "ActAdvanceSleepTimers",
    "ActEnterDeepSleep",
    "ActWakeFromDeepSleep",
    "ActExpireWarmState",
    "ActExecOwnerControl",
    "ActBridgeToMqtt",
    "ActStopGenerating",
    "ActOverhearBundleSuppress",
    "ActAlligatorTimeoutFailover",
    "ActOneWayRxProgress",
    "ActPowerDownColdBoot",
}

EXPECTED_NODE_AGENT_VARS = {
    "nowMs",
    "phase",
    "powerState",
    "radioMode",
    "rebootEpoch",
    "warmValid",
    "rtcValid",
    "driftAccumMs",
    "leafCursor",
    "deliveredEvents",
    "pendingRetryCount",
    "alligatorCooldownUntilMs",
    "uplinkOkPermille",
    "bestAnchorId",
    "lastInput",
    "lastOutputs",
    "lastTxLen",
    "lastTxLegal",
}

EXPECTED_NODE_AGENT_INPUT_TAGS = {
    "InInit",
    "InDiscoveryScan",
    "InTxDone",
    "InRxBeacon",
    "InRxDataBundle",
    "InLeafCursorSync",
    "InCursorSyncTimeout",
    "InRecordTx",
    "InUplinkAckCheck",
    "InAppOriginRetry",
    "InSleepLockReap",
    "InDriftBeaconTick",
    "InColdBoot",
}

EXPECTED_QUINT_ENUMS: dict[str, list[str]] = {
    "Priority": ["P0_SOS", "P1_DeltaOrCoT", "P2_TelemetryOrBackfill"],
    "RendezvousPhase": ["UnkeyedDiscovery", "LocalWorkingSlot", "SyncLostFallback"],
    "PowerState": ["PowerDown", "DeepSleep", "WarmSleep", "Active"],
    "SleepLockKind": [
        "RadioTxActive",
        "RadioRxWindow",
        "DiscoveryDwell",
        "CryptoHandshake",
        "SramSessionRetention",
        "CadWorArmed",
        "PeripheralDisplayOrBle",
    ],
    "ScopeTag": ["LocalOnly", "CellCluster", "GlobalBackhaul"],
}

REQUIRED_TOPO_COMMANDS = (
    "check NoRfMqttEchoLoops",
    "check LocalScopeNeverCrossesMqtt",
    "check OpaqueRepeaterIsolation",
    "check SubsettedKeyScopeIsolation",
    "check DeviceIdDistinctFromOwnerId",
    "check SpoofedOwnerOrUnboundDeviceNeverControls",
    "check MultiOwnerThresholdEnforced",
    "check RevokedOwnerOrStaleEpochRejected",
    "check DiscoveryAndWorkingChannelSeparated",
    "check SleepLockPreventsLowerPowerState",
    "check BidirectionalAnchorReachability",
    "check NoExternalBridgeEchoLoops",
    "check NoMicroAnchorChaining",
    "check OpaqueMicroAnchorIsolation",
    "check NoLoopUnderDynamicMicroAnchorReparenting",
    "check DynamicReparentPreservesOpaqueIsolation",
    "check PrivateRecordNeverLeaksToUnfollowedScope",
    "check OpaqueAnchorNeverHoldsBoardOrDmKey",
    "check OwnerTelemetryRequiresAuthorizedAcl",
    "check LateralMicroAnchorSideChannelAndSingleUploader",
    "run witness_bridged_mesh",
    "run witness_multi_device_and_shared_owner",
    "run witness_sleep_lock_and_discovery_handoff",
    "run witness_asymmetric_alligator_via_ferry",
    "run witness_border_bridge_compat",
    "run witness_micro_anchor_shadowed_leaf",
    "run witness_dynamic_micro_anchor_reparenting",
    "run witness_scoped_board_and_dm_isolation",
    "run witness_micro_lateral_side_channel_and_single_uploader",
)

REQUIRED_REG_COMMANDS = (
    "check Eu868H17RejectsShortTurbo",
    "check Us915RejectsSingleChLongFast",
    "check Eu868TightSubBandsRejectSf11_125",
    "check Fsk300kRejectedInEuH17",
    "check Eu868H15DiscoveryRejectsHighErpAndWideBw",
    "run witness_eu868_h17_shortfast",
    "run witness_us915_compliant_pair",
    "run witness_ext1_fsk_and_2g4",
    "run witness_eu868_discovery_and_working_split",
)

MIN_KANI_HARNESSES = 130


def read_all_core_rs() -> str:
    return "\n".join(p.read_text(encoding="utf-8") for p in sorted(CORE_DIR.glob("*.rs")))


def check_constants(rust_src: str, quint_src: str, alloy_reg_src: str) -> list[str]:
    errs: list[str] = []
    for name, expected in EXPECTED_CONSTANTS.items():
        r_m = re.search(rf"pub\s+const\s+{name}\s*:\s*\w+\s*=\s*([0-9_]+|MAX_LORA_PAYLOAD_BYTES)\s*;", rust_src)
        if not r_m:
            errs.append(f"Rust constant missing: {name}")
        else:
            raw = r_m.group(1)
            val = 237 if raw == "MAX_LORA_PAYLOAD_BYTES" else int(raw.replace("_", ""))
            if val != expected:
                errs.append(f"Rust {name}={val} != expected {expected}")

        q_m = re.search(rf"(?:pure\s+val|const)\s+{name}\s*:\s*int\s*=\s*(\d+)", quint_src)
        if not q_m:
            errs.append(f"Quint constant missing: {name}")
        elif int(q_m.group(1)) != expected:
            errs.append(f"Quint {name}={q_m.group(1)} != expected {expected}")

    # Pre-scaled Alloy regulatory constants (10 ms units for dwell, exact channel floors)
    if "US_FHSS_50CH.fhssMinCh = 50" not in alloy_reg_src or "US_FHSS_50CH.maxDwell10ms = 40" not in alloy_reg_src:
        errs.append("Alloy US_FHSS_50CH pre-scaled constants drifted from Rust (50 ch, 40*10ms = 400ms)")
    if "US_FHSS_25CH.fhssMinCh = 25" not in alloy_reg_src or "US_FHSS_25CH.maxDwell10ms = 40" not in alloy_reg_src:
        errs.append("Alloy US_FHSS_25CH pre-scaled constants drifted from Rust (25 ch, 40*10ms = 400ms)")

    return errs


def check_enums(rust_src: str, quint_src: str) -> list[str]:
    errs: list[str] = []
    required = {
        "EuSubBand": ["H1_3", "H1_4", "H1_5", "H1_6", "H1_7"],
        "UsMode": ["Fhss50Ch", "Fhss25Ch", "Dts500k"],
        "Priority": ["P0Sos", "P1Standard", "P2Backfill"],
        "HeaderProfile": ["Baseline", "FullAead", "ScopedAead"],
        "CipherSuite": [
            "X25519ChaCha20Poly1305",
            "X25519Aes256Gcm",
            "LegacyPskAesCtrHmac",
            "HybridX25519MlKem768",
        ],
        "RendezvousPhase": ["UnkeyedDiscovery", "LocalWorkingSlot", "SyncLostFallback"],
        "PowerState": ["PowerDown", "DeepSleep", "WarmSleep", "Active"],
        "SleepLockKind": [
            "RadioTxActive",
            "RadioRxWindow",
            "DiscoveryDwell",
            "CryptoHandshake",
            "SramSessionRetention",
            "CadWorArmed",
            "PeripheralDisplayOrBle",
        ],
        "ScopeTag": ["LocalOnly", "CellCluster", "GlobalBackhaul"],
    }
    for enum_name, variants in required.items():
        m = re.search(rf"pub\s+enum\s+{enum_name}\s*\{{([^}}]+)\}}", rust_src, re.DOTALL)
        if not m:
            errs.append(f"Missing Rust enum {enum_name}")
            continue
        body = m.group(1)
        for v in variants:
            if not re.search(rf"\b{v}\b", body):
                errs.append(f"Missing variant {enum_name}::{v}")

    for q_enum, variants in EXPECTED_QUINT_ENUMS.items():
        m = re.search(rf"type\s+{q_enum}\s*=\s*(.*?)(?:\n\s*\n|\n\s*type\b|\Z)", quint_src, re.DOTALL)
        if not m:
            errs.append(f"Missing Quint enum {q_enum}")
            continue
        body = m.group(1)
        for v in variants:
            if not re.search(rf"\b{v}\b", body):
                errs.append(f"Missing Quint variant {q_enum}::{v}")
        # Enforce 1-to-1 Rust <-> Quint variant cardinality parity
        rust_variants = required[q_enum]
        if len(rust_variants) != len(variants):
            errs.append(
                f"Rust<->Quint cardinality mismatch for {q_enum}: "
                f"Rust={len(rust_variants)} vs Quint={len(variants)}"
            )
    return errs


def check_kani_floor() -> list[str]:
    kani_file = CORE_DIR / "kani_proofs.rs"
    if not kani_file.exists():
        return ["Missing crates/meshanthrope-core/src/kani_proofs.rs"]
    src = kani_file.read_text(encoding="utf-8")
    if "#[ignore]" in src:
        return ["Forbidden #[ignore] found in kani_proofs.rs"]
    harnesses = re.findall(r"#\[kani::proof\]", src)
    if len(harnesses) < MIN_KANI_HARNESSES:
        return [f"Kani harness count {len(harnesses)} < floor {MIN_KANI_HARNESSES}"]
    if "fn proof_link_tpc_owner_bounds_bypass_restore_and_reset(" not in src:
        return ["Missing required MA-65 Kani harness `proof_link_tpc_owner_bounds_bypass_restore_and_reset` in kani_proofs.rs"]
    for harness in (
        "proof_mission_sleep_wake_capabilities_and_duty_debt_bounds",
        "proof_radio_controller_settle_idle_sink_rejection_non_mutation",
        "proof_beacon_tick_to_rx_single_drift_evaluation_across_clock_sources",
    ):
        if f"fn {harness}(" not in src:
            return [f"Missing required MA-56/MA-66 Kani harness `{harness}` in kani_proofs.rs"]
    return []


def check_forwarding_kani_floor() -> list[str]:
    errors = []
    for path, floor in (
        (MESHTASTIC_KANI, 5),
        (FORWARD_API_KANI, 2),
        (DEVICE_KANI, 18),
        (SIM_SCORING_KANI, 25),
        (APPS_KANI, 5),
        (APPS_STATE_DIGEST_KANI, 2),
    ):
        if not path.exists():
            errors.append(f"Missing forwarding Kani proofs: {path}")
            continue
        source = path.read_text(encoding="utf-8")
        if "#[ignore]" in source:
            errors.append(f"Forbidden #[ignore] in {path}")
        count = len(re.findall(r"#\[kani::proof\]", source))
        if count < floor:
            errors.append(f"{path} Kani harness count {count} < floor {floor}")
        if path == DEVICE_KANI:
            for harness in (
                "proof_ble_companion_controller_idle_policy_and_sleep_capabilities",
                "proof_rtc_allocator_storable_handles_and_deep_sleep_permit",
                "proof_rc_cal_interval_prevents_rtc_margin_gap_reset",
            ):
                if f"fn {harness}(" not in source:
                    errors.append(f"Missing required MA-56/MA-66/HYP-06 device Kani harness `{harness}` in {path}")
    return errors


def check_timer_working_split() -> list[str]:
    path = CORE_DIR / "kani_proofs.rs"
    source = path.read_text(encoding="utf-8")
    cases = re.findall(
        r"kani_timer_working_proof!\(\s*(\w+)\s*,\s*NodeRoleKind::(\w+)\s*,\s*"
        r"SimRegime::(\w+)\s*,\s*TimerId::(\w+)\s*\)",
        source,
    )
    expected = {
        (role, region, timer)
        for role in ("HilltopAnchor", "BatteryLeaf")
        for region in ("Eu868", "Us915")
        for timer in ("BeaconTick", "DiscoveryScan", "DtnDrain", "SleepLockReap")
    }
    names = [name for name, _, _, _ in cases]
    observed = {(role, region, timer) for _, role, region, timer in cases}
    if len(cases) != len(expected) or len(set(names)) != len(expected) or observed != expected:
        return ["Kani working-timer split does not cover all original role/region/timer cases"]
    if "proof_node_agent_step_237b_timer_working" not in names:
        return ["Original working-timer Kani harness name is missing"]
    helper = re.search(r"fn kani_timer_working_case\b(.*?)\n}", source, re.DOTALL)
    if not helper or "agent.step(" not in helper.group(1) or "assert_out_237b(&out)" not in helper.group(1):
        return ["Working-timer split must execute the agent and preserve its 237-byte assertion"]
    return []


def check_timer_discovery_split() -> list[str]:
    source = (CORE_DIR / "kani_proofs.rs").read_text(encoding="utf-8")
    cases = re.findall(
        r"kani_timer_discovery_proof!\(\s*(\w+)\s*,\s*NodeRoleKind::(\w+)\s*,\s*"
        r"SimRegime::(\w+)\s*\)", source,
    )
    expected = {(role, region) for role in ("HilltopAnchor", "BatteryLeaf") for region in ("Eu868", "Us915")}
    names = [name for name, _, _ in cases]
    if len(cases) != len(expected) or len(set(names)) != len(expected) or {(role, region) for _, role, region in cases} != expected:
        return ["Kani discovery-timer split does not cover all original role/region cases"]
    if "proof_node_agent_step_237b_timer_discovery" not in names:
        return ["Original discovery-timer Kani harness name is missing"]
    helper = re.search(r"fn kani_timer_discovery_case\b(.*?)\n}", source, re.DOTALL)
    if not helper or "agent.step(" not in helper.group(1) or "assert_out_237b(&out)" not in helper.group(1):
        return ["Discovery-timer split must execute the agent and preserve its 237-byte assertion"]
    return []


def check_app_tx_split() -> list[str]:
    source = (CORE_DIR / "kani_proofs.rs").read_text(encoding="utf-8")
    cases = re.findall(
        r"kani_app_tx_proof!\(\s*(\w+)\s*,\s*NodeRoleKind::(\w+)\s*,\s*"
        r"SimRegime::(\w+)\s*,\s*Priority::(\w+)\s*,\s*([0-2])\s*\)", source,
    )
    expected = {
        (role, region, priority, length)
        for role in ("HilltopAnchor", "BatteryLeaf")
        for region in ("Eu868", "Us915")
        for priority in ("P0Sos", "P1Standard", "P2Backfill")
        for length in ("0", "1", "2")
    }
    names = [name for name, _, _, _, _ in cases]
    if len(cases) != len(expected) or len(set(names)) != len(expected) or {(r, g, p, n) for _, r, g, p, n in cases} != expected:
        return ["Kani app-TX split does not cover all original role/region/priority/length cases"]
    if not {"proof_node_agent_step_237b_app_tx_leaf", "proof_node_agent_step_237b_app_tx_anchor"}.issubset(names):
        return ["Original app-TX Kani harness names are missing"]
    helper = re.search(r"fn kani_app_tx_case\b(.*?)\n}", source, re.DOTALL)
    required = ("let payload: [u8; 2] = kani::any()", "let eid: u32 = kani::any()", "agent.step_record_tx(", "assert_out_237b(&out)")
    if not helper or any(item not in helper.group(1) for item in required):
        return ["App-TX split must preserve symbolic payload, length, event ID and the output assertion"]
    return []


def check_quint_invariants(quint_src: str) -> list[str]:
    errs: list[str] = []
    invs = re.findall(r"\bval\s+(inv_\w+)\s*=", quint_src)
    state_invs = [i for i in invs if i != "inv_all"]
    if not state_invs:
        return ["No `val inv_*` invariants found in Quint spec"]
    m_all = re.search(r"\bval\s+inv_all\s*=\s*and\(([^)]+)\)", quint_src, re.DOTALL)
    if not m_all:
        return ["Missing `val inv_all = and(...)` in Quint spec"]
    inv_all_body = m_all.group(1)
    for inv in state_invs:
        if not re.search(rf"\b{inv}\b", inv_all_body):
            errs.append(f"Quint invariant `{inv}` is NOT included in `inv_all`")

    for prop in ("prop_eventual_convergence", "prop_rendezvous_no_deadlock"):
        if not re.search(rf"\btemporal\s+{prop}\s*=", quint_src):
            errs.append(f"Missing Quint temporal property `{prop}`")
    return errs


def check_itf_trace() -> list[str]:
    if not ITF_TRACE.exists():
        return [f"Missing ITF trace {ITF_TRACE} (generate with quint run --out-itf=...)"]
    data = json.loads(ITF_TRACE.read_text(encoding="utf-8"))
    vars_hdr = set(data.get("vars", []))
    if vars_hdr != EXPECTED_QUINT_VARS:
        return [f"ITF vars header mismatch: got {sorted(vars_hdr)}, expected {sorted(EXPECTED_QUINT_VARS)}"]
    states = data.get("states", [])
    if len(states) < 2:
        return ["ITF trace must contain at least 2 states"]
    for idx, st in enumerate(states):
        st_vars = set(st.keys()) - {"#meta"}
        if st_vars != EXPECTED_QUINT_VARS:
            return [f"ITF state {idx} vars mismatch: got {sorted(st_vars)}, expected {sorted(EXPECTED_QUINT_VARS)}"]

    if not ITF_REPLAY_PY.exists():
        return [f"Missing ITF replay test {ITF_REPLAY_PY}"]
    replay_src = ITF_REPLAY_PY.read_text(encoding="utf-8")
    for var in EXPECTED_QUINT_VARS:
        if f'"{var}"' not in replay_src:
            return [f"test_itf_replay.py missing expected Quint var `{var}`"]
    return []


def check_meshtastic_itf(quint_src: str) -> list[str]:
    if not MESHTASTIC_ITF.exists() or not MESHTASTIC_REPLAY.exists():
        return ["Meshtastic ITF trace or Rust replay is missing"]
    variables = set(re.findall(r"\bvar\s+(\w+)\s*:", quint_src))
    if variables != MESHTASTIC_VARS:
        return ["Meshtastic Quint variable set drifted"]
    try:
        data = json.loads(MESHTASTIC_ITF.read_text(encoding="utf-8"))
        if len(data["vars"]) != len(MESHTASTIC_VARS) or set(data["vars"]) != MESHTASTIC_VARS:
            return ["Meshtastic ITF vars header mismatch"]
        states = data["states"]
        if len(states) < 2:
            return ["Meshtastic ITF requires at least two states"]
        actions: set[int] = set()
        for index, state in enumerate(states):
            if set(state) != MESHTASTIC_VARS | {"#meta"} or state["#meta"]["index"] != index:
                return [f"Meshtastic ITF state {index} has invalid variables or index"]
            for name in MESHTASTIC_VARS:
                value = state[name]
                if not isinstance(value, dict) or set(value) != {"#bigint"}:
                    return [f"Meshtastic ITF state {index} has invalid {name}"]
                if not isinstance(value["#bigint"], str) or not value["#bigint"].isdigit():
                    return [f"Meshtastic ITF state {index} has invalid integer {name}"]
            if index:
                actions.add(int(state["lastAction"]["#bigint"]))
        if actions != set(range(8)):
            return [f"Meshtastic ITF action coverage mismatch: {sorted(actions)}"]
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
        return [f"Meshtastic ITF invalid: {error}"]
    replay = MESHTASTIC_REPLAY.read_text(encoding="utf-8")
    if "quint_itf_replay_matches_real_transactional_router" not in replay or "#[ignore]" in replay:
        return ["Meshtastic Rust ITF replay is missing or ignored"]
    return []


def check_scoped_records_quint() -> list[str]:
    errs: list[str] = []
    if not SCOPED_RECORDS_QUINT.exists():
        return [f"Missing Quint spec {SCOPED_RECORDS_QUINT}"]
    src = SCOPED_RECORDS_QUINT.read_text(encoding="utf-8")
    if "_ =>" in src:
        errs.append("Forbidden wildcard `_ =>` found in scoped_records.qnt")

    invs = re.findall(r"\bval\s+(inv_\w+)\s*=", src)
    state_invs = [i for i in invs if i != "inv_all"]
    if not state_invs:
        errs.append("No `val inv_*` invariants found in scoped_records.qnt")
    m_all = re.search(r"\bval\s+inv_all\s*=\s*and\(([^)]+)\)", src, re.DOTALL)
    if not m_all:
        errs.append("Missing `val inv_all = and(...)` in scoped_records.qnt")
    else:
        inv_all_body = m_all.group(1)
        for inv in state_invs:
            if not re.search(rf"\b{inv}\b", inv_all_body):
                errs.append(f"scoped_records.qnt invariant `{inv}` is NOT included in `inv_all`")

    act_m = re.search(r"type\s+RecordAction\s*=\s*(.*?)(?:\n\s*\n|\n\s*pure\b|\Z)", src, re.DOTALL)
    if not act_m:
        errs.append("Missing `type RecordAction` in scoped_records.qnt")
    else:
        q_tags = set(re.findall(r"\|\s*(Act[A-Za-z0-9_]+)\b", act_m.group(1)))
        if q_tags != EXPECTED_SCOPED_RECORDS_ACTIONS:
            errs.append(
                f"scoped_records.qnt RecordAction tags drifted: got {sorted(q_tags)}, "
                f"expected {sorted(EXPECTED_SCOPED_RECORDS_ACTIONS)}"
            )

    declared_vars = set(re.findall(r"\bvar\s+(\w+)\s*:", src))
    if declared_vars != EXPECTED_SCOPED_RECORDS_VARS:
        errs.append(
            f"scoped_records.qnt vars drifted: got {sorted(declared_vars)}, "
            f"expected {sorted(EXPECTED_SCOPED_RECORDS_VARS)}"
        )

    if not SCOPED_RECORDS_ITF.exists():
        errs.append(f"Missing scoped_records ITF trace {SCOPED_RECORDS_ITF}")
        return errs

    try:
        data = json.loads(SCOPED_RECORDS_ITF.read_text(encoding="utf-8"))
        vars_hdr = set(data.get("vars", []))
        if len(data.get("vars", [])) != len(EXPECTED_SCOPED_RECORDS_VARS) or vars_hdr != EXPECTED_SCOPED_RECORDS_VARS:
            errs.append(
                f"scoped_records ITF vars header mismatch: got {sorted(vars_hdr)}, "
                f"expected {sorted(EXPECTED_SCOPED_RECORDS_VARS)}"
            )
        states = data.get("states", [])
        if len(states) < 2:
            errs.append("scoped_records ITF trace must contain at least 2 states")
        observed_actions: set[str] = set()
        for idx, st in enumerate(states):
            if set(st.keys()) != EXPECTED_SCOPED_RECORDS_VARS | {"#meta"} or st["#meta"].get("index") != idx:
                errs.append(f"scoped_records ITF state {idx} has invalid variables or index")
                break
            if any(v == "*" for v in st.values()):
                errs.append(f"scoped_records ITF state {idx} contains forbidden wildcard `*`")
                break
            act = st.get("lastAction")
            tag = act.get("tag") if isinstance(act, dict) else None
            if tag not in EXPECTED_SCOPED_RECORDS_ACTIONS:
                errs.append(f"scoped_records ITF state {idx} has invalid lastAction tag `{tag}`")
                break
            observed_actions.add(tag)
        if not errs and observed_actions != EXPECTED_SCOPED_RECORDS_ACTIONS:
            errs.append(
                f"scoped_records ITF missing action coverage: {sorted(EXPECTED_SCOPED_RECORDS_ACTIONS - observed_actions)}"
            )
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
        errs.append(f"scoped_records ITF invalid: {error}")

    if not SCOPED_RECORDS_RUST_ITF.exists():
        errs.append(f"Missing Rust scoped_records ITF replay test {SCOPED_RECORDS_RUST_ITF}")
    else:
        replay_src = SCOPED_RECORDS_RUST_ITF.read_text(encoding="utf-8")
        if "#[ignore]" in replay_src:
            errs.append("Forbidden #[ignore] found in scoped_records_itf_conformance.rs")
        if re.search(r"_\s*=>", replay_src):
            errs.append("Forbidden wildcard fallback `_ =>` found in scoped_records_itf_conformance.rs")
        if "fn scoped_records_itf_replay_matches_real_store_and_telemetry_rpc" not in replay_src:
            errs.append("Missing replay test fn in scoped_records_itf_conformance.rs")
        for var in sorted(EXPECTED_SCOPED_RECORDS_VARS):
            if f'"{var}"' not in replay_src:
                errs.append(f"scoped_records_itf_conformance.rs missing expected Quint var `{var}`")
        for tag in sorted(EXPECTED_SCOPED_RECORDS_ACTIONS):
            if f'"{tag}"' not in replay_src:
                errs.append(f"scoped_records_itf_conformance.rs missing RecordAction tag `{tag}`")

    return errs


def check_rust_itf_conformance(rust_src: str, quint_src: str) -> list[str]:
    errs: list[str] = []

    # Pure #![no_std] zero-alloc guard: [dependencies] in meshanthrope-core/Cargo.toml must stay empty
    cargo_src = CORE_CARGO_TOML.read_text(encoding="utf-8")
    deps_m = re.search(r"^\[dependencies\]\s*\n(.*?)(?=^\[|\Z)", cargo_src, re.MULTILINE | re.DOTALL)
    if not deps_m:
        errs.append("meshanthrope-core/Cargo.toml missing [dependencies] section")
    else:
        non_comment_deps = [
            ln.strip()
            for ln in deps_m.group(1).splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        if non_comment_deps:
            errs.append(
                f"meshanthrope-core [dependencies] must remain empty for #![no_std]/zero-alloc; found {non_comment_deps}"
            )

    # Verify Quint ActionEvent and Rust ConformanceAction match EXPECTED_ACTION_TAGS (20 variants)
    act_q_m = re.search(r"type\s+ActionEvent\s*=\s*(.*?)(?:\n\s*\n|\n\s*type\b|\Z)", quint_src, re.DOTALL)
    if not act_q_m:
        errs.append("Missing Quint `type ActionEvent` in lora_reconcile.qnt")
    else:
        q_tags = set(re.findall(r"\|\s*(Act[A-Za-z0-9_]+)\b", act_q_m.group(1)))
        if q_tags != EXPECTED_ACTION_TAGS:
            errs.append(
                f"Quint ActionEvent tags drifted: got {sorted(q_tags)}, expected {sorted(EXPECTED_ACTION_TAGS)}"
            )

    act_r_m = re.search(r"pub\s+enum\s+ConformanceAction\s*\{(.*?)\n\}", rust_src, re.DOTALL)
    if not act_r_m:
        errs.append("Missing Rust `pub enum ConformanceAction` in conformance.rs")
    else:
        r_tags = set(re.findall(r"^\s*(Act[A-Za-z0-9_]+)\b", act_r_m.group(1), re.MULTILINE))
        if r_tags != EXPECTED_ACTION_TAGS:
            errs.append(
                f"Rust ConformanceAction variants drifted: got {sorted(r_tags)}, expected {sorted(EXPECTED_ACTION_TAGS)}"
            )

    if not RUST_ITF_CONFORMANCE.exists():
        errs.append(f"Missing Rust ITF conformance test {RUST_ITF_CONFORMANCE}")
        return errs

    rs_src = RUST_ITF_CONFORMANCE.read_text(encoding="utf-8")
    if "#[ignore]" in rs_src:
        errs.append("Forbidden #[ignore] found in quint_itf_conformance.rs")
    if "_ =>" in rs_src:
        errs.append("Forbidden wildcard fallback `_ =>` found in quint_itf_conformance.rs")

    for var in EXPECTED_QUINT_VARS:
        if f'"{var}"' not in rs_src:
            errs.append(f"quint_itf_conformance.rs missing expected Quint var `{var}`")

    decode_m = re.search(r"fn\s+decode_last_action\b(.*?)(?:\nfn\s|\Z)", rs_src, re.DOTALL)
    if not decode_m:
        errs.append("quint_itf_conformance.rs missing `fn decode_last_action`")
    else:
        decode_body = decode_m.group(1)
        if "_ =>" in decode_body:
            errs.append("Wildcard `_ =>` found inside `decode_last_action` in quint_itf_conformance.rs")
        for tag in EXPECTED_ACTION_TAGS:
            if f'"{tag}"' not in decode_body:
                errs.append(f"quint_itf_conformance.rs `decode_last_action` missing ActionEvent tag `{tag}`")

    if SIM_ITF_CONFORMANCE.exists():
        sim_src = SIM_ITF_CONFORMANCE.read_text(encoding="utf-8")
        if "#[ignore]" in sim_src:
            errs.append("Forbidden #[ignore] found in quint_sim_conformance.rs")
        if "_ =>" in sim_src:
            errs.append("Forbidden wildcard fallback `_ =>` found in quint_sim_conformance.rs")
        for var in EXPECTED_QUINT_VARS:
            if f'"{var}"' not in sim_src:
                errs.append(f"quint_sim_conformance.rs missing expected Quint var `{var}`")

    return errs


def check_node_agent_conformance() -> list[str]:
    errs: list[str] = []
    if not NODE_AGENT_QUINT.exists():
        return [f"Missing Quint spec {NODE_AGENT_QUINT}"]
    na_src = NODE_AGENT_QUINT.read_text(encoding="utf-8")

    invs = re.findall(r"\bval\s+(inv_\w+)\s*=", na_src)
    state_invs = [i for i in invs if i != "inv_all"]
    if not state_invs:
        errs.append("No `val inv_*` invariants found in node_agent.qnt")
    m_all = re.search(r"\bval\s+inv_all\s*=\s*and\(([^)]+)\)", na_src, re.DOTALL)
    if not m_all:
        errs.append("Missing `val inv_all = and(...)` in node_agent.qnt")
    else:
        inv_all_body = m_all.group(1)
        for inv in state_invs:
            if not re.search(rf"\b{inv}\b", inv_all_body):
                errs.append(f"node_agent.qnt invariant `{inv}` is NOT included in `inv_all`")

    act_m = re.search(r"type\s+AgentInput\s*=\s*(.*?)(?:\n\s*\n|\n\s*type\b|\n\s*pure\b|\Z)", na_src, re.DOTALL)
    if not act_m:
        errs.append("Missing `type AgentInput` in node_agent.qnt")
    else:
        q_tags = set(re.findall(r"\|\s*(In[A-Za-z0-9_]+)\b", act_m.group(1)))
        if q_tags != EXPECTED_NODE_AGENT_INPUT_TAGS:
            errs.append(
                f"node_agent.qnt AgentInput tags drifted: got {sorted(q_tags)}, expected {sorted(EXPECTED_NODE_AGENT_INPUT_TAGS)}"
            )

    if not NODE_AGENT_ITF.exists():
        errs.append(f"Missing node_agent ITF trace {NODE_AGENT_ITF}")
    else:
        data = json.loads(NODE_AGENT_ITF.read_text(encoding="utf-8"))
        vars_hdr = set(data.get("vars", []))
        if vars_hdr != EXPECTED_NODE_AGENT_VARS:
            errs.append(
                f"node_agent ITF vars header mismatch: got {sorted(vars_hdr)}, expected {sorted(EXPECTED_NODE_AGENT_VARS)}"
            )
        states = data.get("states", [])
        if len(states) < 2:
            errs.append("node_agent ITF trace must contain at least 2 states")
        for idx, st in enumerate(states):
            st_vars = set(st.keys()) - {"#meta"}
            if st_vars != EXPECTED_NODE_AGENT_VARS:
                errs.append(
                    f"node_agent ITF state {idx} vars mismatch: got {sorted(st_vars)}, expected {sorted(EXPECTED_NODE_AGENT_VARS)}"
                )
                break

    if not NODE_AGENT_RUST_CONFORMANCE.exists():
        errs.append(f"Missing Rust node_agent ITF conformance test {NODE_AGENT_RUST_CONFORMANCE}")
        return errs
    na_rs = NODE_AGENT_RUST_CONFORMANCE.read_text(encoding="utf-8")
    if "#[ignore]" in na_rs:
        errs.append("Forbidden #[ignore] found in node_agent_itf_conformance.rs")
    if "_ =>" in na_rs:
        errs.append("Forbidden wildcard fallback `_ =>` found in node_agent_itf_conformance.rs")
    for var in EXPECTED_NODE_AGENT_VARS:
        if f'"{var}"' not in na_rs:
            errs.append(f"node_agent_itf_conformance.rs missing expected Quint var `{var}`")
    decode_m = re.search(r"fn\s+decode_agent_input\b(.*?)(?:\nfn\s|\Z)", na_rs, re.DOTALL)
    if not decode_m:
        errs.append("node_agent_itf_conformance.rs missing `fn decode_agent_input`")
    else:
        decode_body = decode_m.group(1)
        if "_ =>" in decode_body:
            errs.append("Wildcard `_ =>` found inside `decode_agent_input` in node_agent_itf_conformance.rs")
        for tag in EXPECTED_NODE_AGENT_INPUT_TAGS:
            if f'"{tag}"' not in decode_body:
                errs.append(f"node_agent_itf_conformance.rs `decode_agent_input` missing AgentInput tag `{tag}`")

    return errs


def check_eu868_discovery_conformance(rust_src: str) -> list[str]:
    errs: list[str] = []
    if not EU868_DISCOVERY_QUINT.exists():
        return [f"Missing Quint spec {EU868_DISCOVERY_QUINT}"]
    src = EU868_DISCOVERY_QUINT.read_text(encoding="utf-8")
    if "_ =>" in src:
        errs.append("Forbidden wildcard `_ =>` found in eu868_discovery.qnt")

    for r_name, q_name, expected in (
        ("HILLTOP_JOIN_ACK_MAX_DELAY_MS", "HILLTOP_ACK_MAX_DELAY_MS", 460),
        ("MICRO_JOIN_ACK_MIN_DELAY_MS", "MICRO_ACK_MIN_DELAY_MS", 580),
    ):
        r_m = re.search(rf"pub\s+const\s+{r_name}\s*:\s*u64\s*=\s*([0-9_]+)\s*;", rust_src)
        if not r_m or int(r_m.group(1).replace("_", "")) != expected:
            errs.append(f"Rust constant {r_name} missing or != {expected}")
        q_m = re.search(rf"pure\s+val\s+{q_name}\s*:\s*int\s*=\s*(\d+)", src)
        if not q_m or int(q_m.group(1)) != expected:
            errs.append(f"eu868_discovery.qnt constant {q_name} missing or != {expected}")

    invs = re.findall(r"\bval\s+(inv_\w+)\s*:", src)
    state_invs = [i for i in invs if i != "inv_all"]
    if not state_invs:
        errs.append("No `val inv_*` invariants found in eu868_discovery.qnt")
    m_all = re.search(r"\bval\s+inv_all\s*=\s*and\(([^)]+)\)", src, re.DOTALL)
    if not m_all:
        errs.append("Missing `val inv_all = and(...)` in eu868_discovery.qnt")
    else:
        inv_all_body = m_all.group(1)
        for inv in state_invs:
            if not re.search(rf"\b{inv}\b", inv_all_body):
                errs.append(f"eu868_discovery.qnt invariant `{inv}` is NOT included in `inv_all`")

    act_m = re.search(r"type\s+DiscoveryAction\s*=\s*(.*?)(?:\n\s*\n|\n\s*var\b|\Z)", src, re.DOTALL)
    if not act_m:
        errs.append("Missing `type DiscoveryAction` in eu868_discovery.qnt")
    else:
        q_tags = set(re.findall(r"\|\s*(Act[A-Za-z0-9_]+)\b", act_m.group(1)))
        if q_tags != EXPECTED_EU868_DISCOVERY_ACTIONS:
            errs.append(
                f"eu868_discovery.qnt DiscoveryAction tags drifted: got {sorted(q_tags)}, "
                f"expected {sorted(EXPECTED_EU868_DISCOVERY_ACTIONS)}"
            )

    declared_vars = set(re.findall(r"\bvar\s+(\w+)\s*:", src))
    if declared_vars != EXPECTED_EU868_DISCOVERY_VARS:
        errs.append(
            f"eu868_discovery.qnt vars drifted: got {sorted(declared_vars)}, "
            f"expected {sorted(EXPECTED_EU868_DISCOVERY_VARS)}"
        )

    if not EU868_DISCOVERY_ITF.exists():
        errs.append(f"Missing eu868_discovery ITF trace {EU868_DISCOVERY_ITF}")
    else:
        try:
            data = json.loads(EU868_DISCOVERY_ITF.read_text(encoding="utf-8"))
            vars_hdr = set(data.get("vars", []))
            if len(data.get("vars", [])) != len(EXPECTED_EU868_DISCOVERY_VARS) or vars_hdr != EXPECTED_EU868_DISCOVERY_VARS:
                errs.append(
                    f"eu868_discovery ITF vars header mismatch: got {sorted(vars_hdr)}, "
                    f"expected {sorted(EXPECTED_EU868_DISCOVERY_VARS)}"
                )
            states = data.get("states", [])
            if len(states) < 2:
                errs.append("eu868_discovery ITF trace must contain at least 2 states")
            observed_actions: set[str] = set()
            for idx, st in enumerate(states):
                if set(st.keys()) != EXPECTED_EU868_DISCOVERY_VARS | {"#meta"} or st["#meta"].get("index") != idx:
                    errs.append(f"eu868_discovery ITF state {idx} has invalid variables or index")
                    break
                if any(v == "*" for v in st.values()):
                    errs.append(f"eu868_discovery ITF state {idx} contains forbidden wildcard `*`")
                    break
                act = st.get("lastAction")
                tag = act.get("tag") if isinstance(act, dict) else None
                if tag not in EXPECTED_EU868_DISCOVERY_ACTIONS:
                    errs.append(f"eu868_discovery ITF state {idx} has invalid lastAction tag `{tag}`")
                    break
                observed_actions.add(tag)
            if not errs and observed_actions != EXPECTED_EU868_DISCOVERY_ACTIONS:
                errs.append(
                    f"eu868_discovery ITF missing action coverage: "
                    f"{sorted(EXPECTED_EU868_DISCOVERY_ACTIONS - observed_actions)}"
                )
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
            errs.append(f"eu868_discovery ITF invalid: {error}")

    if not EU868_DISCOVERY_RUST_ITF.exists():
        errs.append(f"Missing Rust eu868_discovery ITF replay test {EU868_DISCOVERY_RUST_ITF}")
    else:
        replay_src = EU868_DISCOVERY_RUST_ITF.read_text(encoding="utf-8")
        if "#[ignore]" in replay_src:
            errs.append("Forbidden #[ignore] found in eu868_discovery_itf_conformance.rs")
        if re.search(r"_\s*=>", replay_src):
            errs.append("Forbidden wildcard fallback `_ =>` found in eu868_discovery_itf_conformance.rs")
        if "fn eu868_discovery_itf_trace_conforms_to_real_anchor_agents" not in replay_src:
            errs.append("Missing replay test fn in eu868_discovery_itf_conformance.rs")
        for var in sorted(EXPECTED_EU868_DISCOVERY_VARS):
            if f'"{var}"' not in replay_src:
                errs.append(f"eu868_discovery_itf_conformance.rs missing expected Quint var `{var}`")
        decode_m = re.search(r"fn\s+decode_discovery_action\b(.*?)(?:\nfn\s|\Z)", replay_src, re.DOTALL)
        if not decode_m:
            errs.append("eu868_discovery_itf_conformance.rs missing `fn decode_discovery_action`")
        else:
            decode_body = decode_m.group(1)
            for tag in sorted(EXPECTED_EU868_DISCOVERY_ACTIONS):
                if f'"{tag}"' not in decode_body:
                    errs.append(
                        f"eu868_discovery_itf_conformance.rs `decode_discovery_action` missing tag `{tag}`"
                    )
        if "DiscoveryJoinFsm" not in replay_src:
            errs.append(
                "eu868_discovery_itf_conformance.rs must invoke `DiscoveryJoinFsm` directly"
            )

    disc_join_path = CORE_DIR / "agent" / "discovery_join.rs"
    if not disc_join_path.exists():
        errs.append(f"Missing single-owner DiscoveryJoinFsm module {disc_join_path}")
    else:
        dj_src = disc_join_path.read_text(encoding="utf-8")
        dj_code = "\n".join(line.split("//", 1)[0] for line in dj_src.splitlines())
        if re.search(r"_\s*=>", dj_code):
            errs.append("Forbidden wildcard fallback `_ =>` found in discovery_join.rs")

    kani_path = CORE_DIR / "kani_proofs.rs"
    if not kani_path.exists():
        errs.append(f"Missing Kani proofs file {kani_path}")
    else:
        kani_src = kani_path.read_text(encoding="utf-8")
        for harness in (
            "proof_discovery_scan_retry_and_channel_isolation",
            "proof_discovery_join_ack_queue_tier_isolation",
            "proof_discovery_join_fsm_scan_and_stagger_invariants",
            "proof_join_admission_table_tier_isolation",
        ):
            if f"fn {harness}" not in kani_src:
                errs.append(f"Missing required Slice 4 Kani harness `{harness}` in kani_proofs.rs")

    return errs


def check_cursor_handoff_conformance() -> list[str]:
    """Verify MA-61 Slice 5a CursorHandoffOwner, Option-backed TrackedAnchor, typed TimerId, and 4-way active-cell SSOT."""
    errs: list[str] = []

    cursor_path = CORE_DIR / "agent" / "cursor_handoff.rs"
    if not cursor_path.exists():
        return [f"Missing single-owner CursorHandoffOwner module {cursor_path}"]
    ch_src = cursor_path.read_text(encoding="utf-8")
    ch_code = "\n".join(line.split("//", 1)[0] for line in ch_src.splitlines())
    if re.search(r"_\s*=>", ch_code):
        errs.append("Forbidden wildcard fallback `_ =>` found in cursor_handoff.rs")
    ta_m = re.search(r"pub struct TrackedAnchor\s*\{([^}]+)\}", ch_src, re.DOTALL)
    if not ta_m:
        errs.append("Could not locate `pub struct TrackedAnchor` in cursor_handoff.rs")
    elif re.search(r"\boccupied\s*:\s*bool\b", ta_m.group(1)):
        errs.append("TrackedAnchor must not carry legacy `occupied: bool` sidecar (must stay Option-backed)")
    if "[Option<TrackedAnchor>; MAX_TRACKED_ANCHORS]" not in ch_src:
        errs.append("CursorHandoffOwner must back anchors with `[Option<TrackedAnchor>; MAX_TRACKED_ANCHORS]`")

    # Zero legacy TIMER_TAG_* / JOIN_ACK_TIMER_TAG anywhere in meshanthrope-core src/tests.
    for scan_dir in (CORE_DIR, ROOT / "crates" / "meshanthrope-core" / "tests"):
        for rs_file in sorted(scan_dir.rglob("*.rs")):
            text = rs_file.read_text(encoding="utf-8")
            if re.search(r"\b(?:TIMER_TAG_|JOIN_ACK_TIMER_TAG)", text):
                errs.append(f"Legacy timer tag constant still referenced in {rs_file}")

    agent_mod_src = (CORE_DIR / "agent" / "mod.rs").read_text(encoding="utf-8")
    for variant in (
        "CtrlPump",
        "BodyFetchTimeout",
        "BackboneStart",
        "BackboneEnd",
        "SyncSlotWake",
        "PendingJoinAck",
    ):
        if variant not in agent_mod_src:
            errs.append(f"TimerId missing required typed variant `{variant}` in agent/mod.rs")

    leaf_sync_src = (CORE_DIR / "agent" / "leaf_sync.rs").read_text(encoding="utf-8")
    if "pub const fn active_cell_views_consistent" not in leaf_sync_src:
        errs.append("leaf_sync.rs missing 4-way SSOT verifier `active_cell_views_consistent`")
    if "fn set_best_anchor(" in leaf_sync_src:
        errs.append("Superseded uncoupled `set_best_anchor` must remain deleted in leaf_sync.rs")

    handoff_itf = ROOT / "crates" / "meshanthrope-core" / "tests" / "cross_anchor_handoff_itf_conformance.rs"
    if not handoff_itf.exists():
        errs.append(f"Missing cross_anchor_handoff ITF test {handoff_itf}")
    else:
        itf_src = handoff_itf.read_text(encoding="utf-8")
        if "#[ignore]" in itf_src:
            errs.append("Forbidden #[ignore] found in cross_anchor_handoff_itf_conformance.rs")
        if re.search(r"_\s*=>", itf_src):
            errs.append("Forbidden wildcard `_ =>` found in cross_anchor_handoff_itf_conformance.rs")
        if "CursorHandoffOwner" not in itf_src:
            errs.append("cross_anchor_handoff_itf_conformance.rs must verify production `CursorHandoffOwner` directly")

    kani_src = (CORE_DIR / "kani_proofs.rs").read_text(encoding="utf-8")
    for harness in (
        "proof_cursor_handoff_role_consistency_and_uid_protection",
        "proof_cursor_handoff_bundle_role_consistency_query",
        "proof_cursor_handoff_16_slot_eviction_protection",
        "proof_cursor_handoff_gap_and_handoff_watermark",
        "proof_cursor_handoff_stale_anchor_and_link_ack",
        "proof_cursor_handoff_coalesce_sack_and_active_cell_ssot",
    ):
        if f"fn {harness}" not in kani_src:
            errs.append(f"Missing required Slice 5a Kani harness `{harness}` in kani_proofs.rs")

    # MA-61 Slice 5b: BodyTransferFsm, ActiveUplinkState, typed builders, & 5 anti-DoS Kani proofs.
    body_transfer_path = CORE_DIR / "agent" / "body_transfer.rs"
    if not body_transfer_path.exists():
        errs.append(f"Missing BodyTransferFsm owner module {body_transfer_path}")
    else:
        bt_src = body_transfer_path.read_text(encoding="utf-8")
        if "pub struct BodyTransferFsm" not in bt_src:
            errs.append("body_transfer.rs missing `pub struct BodyTransferFsm`")
        if re.search(r"^\s*(?:pub\s+)?occupied\s*:\s*bool", bt_src, re.MULTILINE):
            errs.append("Forbidden `occupied: bool` sidecar found in body_transfer.rs")
    if "struct SharedScratch" in agent_mod_src or "enum SharedScratch" in agent_mod_src:
        errs.append("Superseded `SharedScratch` must remain deleted in agent/mod.rs")

    leased_itf = ROOT / "crates" / "meshanthrope-core" / "tests" / "leased_phy_turnaround_itf_conformance.rs"
    if not leased_itf.exists():
        errs.append(f"Missing leased_phy_turnaround ITF test {leased_itf}")
    else:
        litf_src = leased_itf.read_text(encoding="utf-8")
        if "#[ignore]" in litf_src:
            errs.append("Forbidden #[ignore] found in leased_phy_turnaround_itf_conformance.rs")
        if re.search(r"_\s*=>", litf_src):
            errs.append("Forbidden wildcard `_ =>` found in leased_phy_turnaround_itf_conformance.rs")
        if "BodyTransferFsm" not in litf_src:
            errs.append("leased_phy_turnaround_itf_conformance.rs must verify production `BodyTransferFsm` directly")

    for harness in (
        "proof_body_transfer_no_scratch_crosstalk_and_p2_isolation",
        "proof_reasm_slot_anti_thrash_and_rx_lease_hard_ceiling",
        "proof_scoped_record_store_tier_and_p0_reservation",
        "proof_ctrl_tx_queue_priority_reservation",
        "proof_nonce_guard_no_burn_on_rejected_tx",
    ):
        if f"fn {harness}" not in kani_src:
            errs.append(f"Missing required Slice 5b Kani harness `{harness}` in kani_proofs.rs")

    return errs


def find_alloy_jar() -> Path | None:
    env_jar = os.environ.get("ALLOY_JAR")
    if env_jar and Path(env_jar).exists():
        return Path(env_jar)
    candidates = [
        Path("/usr/local/share/alloy/org.alloytools.alloy.dist.jar"),
        Path.home() / ".cache/alloy/6.2.0/org.alloytools.alloy.dist.jar",
        *sorted((Path.home() / ".cache/tool-cache").glob("*/alloy/6.2.0/org.alloytools.alloy.dist.jar")),
    ]
    for c in candidates:
        if c.exists():
            return c
    return None


def parse_alloy_commands(output: str) -> list[tuple[str, str, str]]:
    commands: list[tuple[str, str, str]] = []
    for line in output.splitlines():
        match = re.fullmatch(r"\s*(\d+)\s*\.\s+(Check|Run)\s+(\S+)(?:\s+.*)?", line)
        if match is None:
            raise ValueError(f"Unrecognized Alloy command: {line}")
        index, kind, name = match.groups()
        if int(index) != len(commands):
            raise ValueError(f"Missing or duplicate Alloy command index: {line}")
        commands.append((index, kind.lower(), name))
    if not commands:
        raise ValueError("Alloy command listing is empty")
    return commands


def check_alloy_models(topo_src: str, reg_src: str, meshtastic_src: str | None = None, *, timeout_seconds: int = 30) -> list[str]:
    errs: list[str] = []
    for cmd in REQUIRED_TOPO_COMMANDS:
        if cmd not in topo_src:
            errs.append(f"{ALLOY_TOPO.name} missing required command `{cmd}`")
    for cmd in REQUIRED_REG_COMMANDS:
        if cmd not in reg_src:
            errs.append(f"{ALLOY_REG.name} missing required command `{cmd}`")
    if meshtastic_src is not None:
        for cmd in MESHTASTIC_ALLOY_COMMANDS:
            if cmd not in meshtastic_src:
                errs.append(f"{ALLOY_MESHTASTIC.name} missing required command `{cmd}`")
    if errs:
        return errs

    jar = find_alloy_jar()
    java = shutil.which("java")
    if jar is None or java is None:
        return [f"Alloy 6.2.0 jar ({jar}) or java ({java}) not available"]

    tasks: list[tuple[Path, str, str, str]] = []
    models = (ALLOY_TOPO, ALLOY_REG, ALLOY_MESHTASTIC) if meshtastic_src is not None else (ALLOY_TOPO, ALLOY_REG)
    for als in models:
        try:
            proc = subprocess.run(
                [java, "-jar", str(jar), "commands", str(als)],
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return [f"Alloy command listing for {als.name} exceeded the {timeout_seconds}-second limit"]
        if proc.returncode != 0:
            return [f"Alloy command listing failed on {als.name}: {(proc.stdout + proc.stderr).strip()}"]
        try:
            tasks.extend((als, index, kind, name) for index, kind, name in parse_alloy_commands(proc.stdout))
        except ValueError as error:
            return [f"{als.name}: {error}"]

    def check_command(task: tuple[Path, str, str, str]) -> list[str]:
        als, index, kind, name = task
        with tempfile.TemporaryDirectory() as td:
            try:
                proc = subprocess.run(
                    [java, "-jar", str(jar), "exec", "-q", "-f", "-c", index, "-o", td, str(als)],
                    capture_output=True,
                    text=True,
                    timeout=timeout_seconds,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                return [f"Alloy {kind} `{name}` in {als.name} exceeded the {timeout_seconds}-second limit"]
            if proc.returncode != 0:
                return [f"Alloy exec failed on {als.name} command {name}: {(proc.stdout + proc.stderr).strip()}"]
            receipt_path = Path(td) / "receipt.json"
            if not receipt_path.exists():
                return [f"Alloy receipt.json missing for {als.name}"]
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
            commands = receipt.get("commands", {})
            if set(commands) != {name} or commands[name].get("type") != kind:
                return [f"Alloy receipt does not match {kind} `{name}` in {als.name}"]
            has_sol = bool(commands[name].get("solution"))
            if kind == "check" and has_sol:
                return [f"Alloy check `{name}` in {als.name} returned SAT (counterexample found!)"]
            if kind == "run" and not has_sol:
                return [f"Alloy witness `{name}` in {als.name} returned UNSAT (vacuous model!)"]
        return []

    with ThreadPoolExecutor(max_workers=8) as executor:
        for command_errors in executor.map(check_command, tasks):
            errs.extend(command_errors)
    return errs


def check_protocol_quint_specs(timeout_seconds: int = 30) -> list[str]:
    """Codified Quint-first drift gate for protocol-mechanic specs & zero-wildcard ITF tests."""
    errs: list[str] = []
    specs = (
        "uplink_fallback",
        "cross_anchor_handoff",
        "leased_phy_turnaround",
        "inter_anchor_sync",
        "micro_anchor_tier",
        "micro_lateral_mesh",
        "link_tpc_adr",
        "mission_sleep",
    )
    for name in specs:
        qnt_path = ROOT / "formal" / "quint" / f"{name}.qnt"
        itf_path = ROOT / "formal" / "quint" / "traces" / f"{name}.itf.json"
        rs_path = ROOT / "crates" / "meshanthrope-core" / "tests" / f"{name}_itf_conformance.rs"
        if not qnt_path.exists():
            errs.append(f"Missing Quint spec {qnt_path}")
            continue
        qnt_src = qnt_path.read_text(encoding="utf-8")
        if "_ =>" in qnt_src:
            errs.append(f"Forbidden wildcard `_ =>` found in {name}.qnt")
        invs = [i for i in re.findall(r"\bval\s+(inv_\w+)\s*=", qnt_src) if i != "inv_all"]
        m_all = re.search(r"\bval\s+inv_all\s*=\s*all\s*\{([^}]+)\}", qnt_src, re.DOTALL)
        if not invs or not m_all:
            errs.append(f"{name}.qnt missing `val inv_*` or `val inv_all = all {{ ... }}`")
        else:
            for inv in invs:
                if not re.search(rf"\b{inv}\b", m_all.group(1)):
                    errs.append(f"{name}.qnt invariant `{inv}` is NOT included in `inv_all`")

        declared_vars = set(re.findall(r"\bvar\s+(\w+)\s*:", qnt_src))
        act_m = re.search(r"type\s+\w+Action\s*=\s*(.*?)(?:\n\s*\n|\n\s*var\b|\Z)", qnt_src, re.DOTALL)
        expected_actions = set(re.findall(r"\|\s*(Act[A-Za-z0-9_]+)\b", act_m.group(1))) if act_m else set()
        if not expected_actions:
            errs.append(f"{name}.qnt missing `type *Action` with `Act*` variants")

        if not itf_path.exists():
            errs.append(f"Missing ITF trace {itf_path}")
        else:
            try:
                data = json.loads(itf_path.read_text(encoding="utf-8"))
                vars_hdr = set(data.get("vars", []))
                if vars_hdr != declared_vars:
                    errs.append(
                        f"{name} ITF vars header mismatch: got {sorted(vars_hdr)}, "
                        f"expected {sorted(declared_vars)}"
                    )
                states = data.get("states", [])
                if len(states) < 2:
                    errs.append(f"{name} ITF trace must contain at least 2 states")
                observed_actions: set[str] = set()
                for idx, st in enumerate(states):
                    if any(v == "*" for v in st.values()):
                        errs.append(f"{name} ITF state {idx} contains forbidden wildcard `*`")
                        break
                    act = st.get("lastAction")
                    tag = act.get("tag") if isinstance(act, dict) else None
                    if isinstance(tag, str) and tag in expected_actions:
                        observed_actions.add(tag)
                if expected_actions and observed_actions != expected_actions:
                    errs.append(
                        f"{name} ITF missing action coverage: {sorted(expected_actions - observed_actions)}"
                    )
            except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError, AttributeError) as exc:
                errs.append(f"Invalid {name} ITF JSON: {exc}")

        if not rs_path.exists():
            errs.append(f"Missing Rust ITF conformance test {rs_path}")
        else:
            rs_src = rs_path.read_text(encoding="utf-8")
            if "_ =>" in rs_src:
                errs.append(f"Forbidden wildcard `_ =>` found in {name}_itf_conformance.rs")
            if "#[ignore]" in rs_src:
                errs.append(f"Forbidden #[ignore] found in {name}_itf_conformance.rs")

    # Live exhaustive TLC verification for all fast (<1s) protocol specs when Quint is installed.
    quint_bin = ROOT / "formal" / "quint" / "node_modules" / ".bin" / "quint"
    if quint_bin.exists():
        for name in ("eu868_discovery",) + specs:
            qnt_path = ROOT / "formal" / "quint" / f"{name}.qnt"
            try:
                proc = subprocess.run(
                    [str(quint_bin), "verify", "--backend=tlc", "--invariant=inv_all", str(qnt_path)],
                    capture_output=True,
                    text=True,
                    timeout=timeout_seconds,
                    check=False,
                )
                if proc.returncode != 0:
                    errs.append(f"TLC verification failed for {name}.qnt: {(proc.stderr or proc.stdout).strip()[:300]}")
            except subprocess.TimeoutExpired:
                errs.append(f"TLC verification timed out (>{timeout_seconds}s) for {name}.qnt")
    return errs


def check_wire_intent_coverage() -> list[str]:
    """Mechanically enforce single-pass wire_intent coverage across MsgType,
    subtypes, DecodedWireFrame, WireIntentTag telemetry labels, RX single-pass
    dispatch, Parquet telemetry, and required Kani harnesses (MA-61 / MA-55)."""
    errs: list[str] = []
    wi_path = ROOT / "crates" / "meshanthrope-core" / "src" / "wire_intent.rs"
    codec_path = ROOT / "crates" / "meshanthrope-core" / "src" / "codec.rs"
    rx_path = ROOT / "crates" / "meshanthrope-core" / "src" / "agent" / "rx.rs"
    kani_path = ROOT / "crates" / "meshanthrope-core" / "src" / "kani_proofs.rs"
    parquet_path = ROOT / "crates" / "mesh-sim" / "src" / "parquet_report.rs"

    if not wi_path.exists():
        return [f"Missing wire_intent module {wi_path}"]

    wi_src = wi_path.read_text(encoding="utf-8")
    codec_src = codec_path.read_text(encoding="utf-8")
    rx_src = rx_path.read_text(encoding="utf-8")
    kani_src = kani_path.read_text(encoding="utf-8")
    parquet_src = parquet_path.read_text(encoding="utf-8")

    # 1. Zero `_ =>` wildcards in wire_intent.rs.
    if re.search(r"_\s*=>", wi_src):
        errs.append("Forbidden wildcard `_ =>` found in wire_intent.rs")

    # 2. Every MsgType variant in codec.rs must be explicitly handled in wire_intent.rs.
    m_msg = re.search(r"pub enum MsgType\s*\{([^}]+)\}", codec_src, re.DOTALL)
    if not m_msg:
        errs.append("Could not locate `pub enum MsgType` in codec.rs")
    else:
        for variant in re.findall(r"^\s*([A-Z][A-Za-z0-9_]*)\s*=", m_msg.group(1), re.MULTILINE):
            if f"MsgType::{variant}" not in wi_src:
                errs.append(f"wire_intent.rs does not explicitly handle MsgType::{variant}")

    # 3. All supported wire subtypes must be handled in wire_intent.rs.
    for subtype in (
        "DIRECT_P2P_SUBTYPE_DATA",
        "DIRECT_P2P_SUBTYPE_LINK_ACK",
        "SUBTYPE_BODY_REQ",
        "SUBTYPE_BODY_CHUNK",
        "SUBTYPE_RECORD_INLINE",
        "NEG_SUBTYPE_IBLT_20",
        "NEG_SUBTYPE_SCOPED_IBLT_20",
        "NEG_SUBTYPE_RATELESS_IBLT",
    ):
        if subtype not in wi_src:
            errs.append(f"wire_intent.rs missing wire subtype `{subtype}`")

    # 4. All 4 decode outcomes + single-pass RX dispatch (no double-decoding in rx.rs).
    for outcome in ("Decoded(", "EncryptedOpaque", "Unsupported", "Malformed"):
        if outcome not in wi_src:
            errs.append(f"wire_intent.rs missing WireDecodeOutcome variant `{outcome}`")
    if "decode_decoded_frame(&hdr, body)" not in rx_src:
        errs.append("agent/rx.rs must dispatch inbound frames via decode_decoded_frame(&hdr, body)")
    for forbidden_redecode in (
        "JoinReq::decode_with_role(",
        "JoinAck::decode_with_head_seq(",
        "SyncCursorReq::decode_body_full(",
        "AppUplinkHeader::decode(",
        "BodyReq::decode(",
        "BodyChunk::decode_with_data(",
        "SignedDiscoveryAdvert::decode(",
        "decode_inline_record(",
    ):
        if forbidden_redecode in rx_src:
            errs.append(f"agent/rx.rs must not re-decode `{forbidden_redecode}` (single-pass violation)")

    # 5. Parquet telemetry exports both TX and RX wire-intent semantics.
    for col in ('"wire_intent"', '"rx_wire_intent"', '"rx_decode_outcome"'):
        if col not in parquet_src:
            errs.append(f"mesh-sim/src/parquet_report.rs missing Parquet column {col}")

    # 6. Required Kani harnesses for wire_intent totality, validation, isolation & encoder parity.
    for harness in (
        "proof_wire_intent_raw_length_totality_0_to_32",
        "proof_wire_intent_raw_totality_33_to_237_beacon_ack",
        "proof_wire_intent_raw_totality_33_to_237_cursor",
        "proof_wire_intent_raw_totality_33_to_237_advert_join",
        "proof_wire_intent_raw_totality_33_to_237_bundle",
        "proof_wire_intent_raw_totality_33_to_237_neg_p2p_uplink",
        "proof_wire_intent_raw_totality_33_to_237_other",
        "proof_wire_intent_decoded_length_totality_lo",
        "proof_wire_intent_decoded_length_totality_hi",
        "proof_wire_intent_cursor_classification",
        "proof_wire_intent_direct_p2p_subtype_validation",
        "proof_wire_intent_bundle_orthogonal_classification",
        "proof_wire_intent_negsync_collision_and_version_bounds",
        "proof_wire_intent_opaque_isolation",
        "proof_classify_wire_intent_total_and_consistent",
        "proof_wire_intent_encoder_p2p_and_uplink",
    ):
        if f"fn {harness}(" not in kani_src:
            errs.append(f"Missing required wire_intent Kani harness `{harness}` in kani_proofs.rs")

    return errs


def main(timeout_seconds: int = 30) -> int:
    rust_src = read_all_core_rs()
    quint_src = QUINT_FILE.read_text(encoding="utf-8")
    topo_src = ALLOY_TOPO.read_text(encoding="utf-8")
    reg_src = ALLOY_REG.read_text(encoding="utf-8")
    meshtastic_src = ALLOY_MESHTASTIC.read_text(encoding="utf-8")
    meshtastic_quint = MESHTASTIC_QUINT.read_text(encoding="utf-8")

    errors: list[str] = []
    errors.extend(check_constants(rust_src, quint_src, reg_src))
    errors.extend(check_enums(rust_src, quint_src))
    errors.extend(check_kani_floor())
    errors.extend(check_forwarding_kani_floor())
    errors.extend(check_timer_working_split())
    errors.extend(check_timer_discovery_split())
    errors.extend(check_app_tx_split())
    errors.extend(check_quint_invariants(quint_src))
    meshtastic_invs = [name for name in re.findall(r"\bval\s+(inv_\w+)\s*=", meshtastic_quint) if name != "inv_all"]
    meshtastic_all = re.search(r"\bval\s+inv_all\s*=\s*and\(([^)]+)\)", meshtastic_quint, re.DOTALL)
    if not meshtastic_invs or not meshtastic_all:
        errors.append("Meshtastic Quint invariants or inv_all missing")
    else:
        for inv in meshtastic_invs:
            if not re.search(rf"\b{inv}\b", meshtastic_all.group(1)):
                errors.append(f"Meshtastic Quint invariant `{inv}` is not included in inv_all")
    errors.extend(check_itf_trace())
    errors.extend(check_meshtastic_itf(meshtastic_quint))
    errors.extend(check_scoped_records_quint())
    errors.extend(check_rust_itf_conformance(rust_src, quint_src))
    errors.extend(check_node_agent_conformance())
    errors.extend(check_eu868_discovery_conformance(rust_src))
    errors.extend(check_cursor_handoff_conformance())
    errors.extend(check_protocol_quint_specs(timeout_seconds=timeout_seconds))
    errors.extend(check_wire_intent_coverage())
    arch_script = ROOT / "tools" / "check_architecture_docs.py"
    arch_proc = subprocess.run(
        [sys.executable, str(arch_script), str(ROOT)],
        capture_output=True,
        text=True,
        check=False,
    )
    if arch_proc.returncode != 0:
        for line in (arch_proc.stderr or arch_proc.stdout).splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("ARCHITECTURE DOCS CHECK FAILED"):
                errors.append(stripped.removeprefix("- "))
    errors.extend(check_alloy_models(topo_src, reg_src, meshtastic_src, timeout_seconds=timeout_seconds))

    if errors:
        print("FORMAL SYNC FAILED:")
        for e in errors:
            print(f"  - {e}")
        return 1

    print("FORMAL SYNC PASSED: Rust/Kani <-> Quint/ITF <-> Alloy 6.2.0 parity verified.")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Check formal-model synchronization and execute all Alloy commands.")
    parser.add_argument("--alloy-timeout", type=int, choices=(30, 60, 300), default=30, metavar="SECONDS",
                        help="per-command Alloy budget: 30 (default), 60, or 300 seconds")
    sys.exit(main(timeout_seconds=parser.parse_args().alloy_timeout))
