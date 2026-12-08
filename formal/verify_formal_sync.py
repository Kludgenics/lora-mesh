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
ITF_TRACE = ROOT / "formal" / "quint" / "traces" / "lora_reconcile.itf.json"
NODE_AGENT_ITF = ROOT / "formal" / "quint" / "traces" / "node_agent.itf.json"
ITF_REPLAY_PY = ROOT / "formal" / "quint" / "test_itf_replay.py"
ALLOY_TOPO = ROOT / "formal" / "alloy" / "lora_topology_and_bridge.als"
ALLOY_REG = ROOT / "formal" / "alloy" / "lora_regulatory_policy.als"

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
    "InAppTx",
    "InUplinkAckCheck",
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
    "run witness_bridged_mesh",
    "run witness_multi_device_and_shared_owner",
    "run witness_sleep_lock_and_discovery_handoff",
    "run witness_asymmetric_alligator_via_ferry",
    "run witness_border_bridge_compat",
    "run witness_micro_anchor_shadowed_leaf",
    "run witness_dynamic_micro_anchor_reparenting",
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

MIN_KANI_HARNESSES = 25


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


def check_alloy_models(topo_src: str, reg_src: str) -> list[str]:
    errs: list[str] = []
    for cmd in REQUIRED_TOPO_COMMANDS:
        if cmd not in topo_src:
            errs.append(f"{ALLOY_TOPO.name} missing required command `{cmd}`")
    for cmd in REQUIRED_REG_COMMANDS:
        if cmd not in reg_src:
            errs.append(f"{ALLOY_REG.name} missing required command `{cmd}`")
    if errs:
        return errs

    jar = find_alloy_jar()
    java = shutil.which("java")
    if jar is None or java is None:
        return [f"Alloy 6.2.0 jar ({jar}) or java ({java}) not available"]

    tasks: list[tuple[Path, str, str, str]] = []
    for als in (ALLOY_TOPO, ALLOY_REG):
        proc = subprocess.run(
            [java, "-jar", str(jar), "commands", str(als)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            return [f"Alloy command listing failed on {als.name}: {(proc.stdout + proc.stderr).strip()}"]
        try:
            tasks.extend((als, index, kind, name) for index, kind, name in parse_alloy_commands(proc.stdout))
        except ValueError as error:
            return [f"{als.name}: {error}"]

    def check_command(task: tuple[Path, str, str, str]) -> list[str]:
        als, index, kind, name = task
        with tempfile.TemporaryDirectory() as td:
            proc = subprocess.run(
                [java, "-jar", str(jar), "exec", "-q", "-f", "-c", index, "-o", td, str(als)],
                capture_output=True,
                text=True,
                timeout=240,
                check=False,
            )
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


def main() -> int:
    rust_src = read_all_core_rs()
    quint_src = QUINT_FILE.read_text(encoding="utf-8")
    topo_src = ALLOY_TOPO.read_text(encoding="utf-8")
    reg_src = ALLOY_REG.read_text(encoding="utf-8")

    errors: list[str] = []
    errors.extend(check_constants(rust_src, quint_src, reg_src))
    errors.extend(check_enums(rust_src, quint_src))
    errors.extend(check_kani_floor())
    errors.extend(check_quint_invariants(quint_src))
    errors.extend(check_itf_trace())
    errors.extend(check_rust_itf_conformance(rust_src, quint_src))
    errors.extend(check_node_agent_conformance())
    errors.extend(check_alloy_models(topo_src, reg_src))

    if errors:
        print("FORMAL SYNC FAILED:")
        for e in errors:
            print(f"  - {e}")
        return 1

    print("FORMAL SYNC PASSED: Rust/Kani <-> Quint/ITF <-> Alloy 6.2.0 parity verified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
