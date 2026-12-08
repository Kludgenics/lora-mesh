"""Strict zero-wildcard ITF conformance replay test for `lora_reconcile.itf.json`."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

ITF_PATH = Path(__file__).resolve().parent / "traces" / "lora_reconcile.itf.json"
EXPECTED_VARS = {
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
}

POWER_RANK = {
    "PowerDown": 0,
    "DeepSleep": 1,
    "WarmSleep": 2,
    "Active": 3,
}

LOCK_MIN_RANK = {
    "RadioTxActive": 3,
    "RadioRxWindow": 3,
    "DiscoveryDwell": 3,
    "CryptoHandshake": 3,
    "SramSessionRetention": 2,
    "CadWorArmed": 2,
    "PeripheralDisplayOrBle": 2,
}

ALL_OWNER_IDS = {"owner_alice", "owner_bob", "owner_mallory"}
ALL_DEVICE_IDS = {"dev_R1", "dev_R2", "dev_L1", "dev_L2", "dev_L3", "dev_L4", "dev_F1", "dev_M1"}


def unwrap_int(v: object) -> int:
    if isinstance(v, int) and not isinstance(v, bool):
        return v
    if isinstance(v, dict) and "#bigint" in v:
        return int(v["#bigint"])
    raise TypeError(f"Expected ITF int, got {v!r}")


def unwrap_map(v: object) -> list[tuple[object, object]]:
    if isinstance(v, dict) and "#map" in v:
        return [(k, val) for k, val in v["#map"]]
    raise TypeError(f"Expected ITF #map, got {v!r}")


def unwrap_set(v: object) -> list[object]:
    if isinstance(v, dict) and "#set" in v:
        return list(v["#set"])
    raise TypeError(f"Expected ITF #set, got {v!r}")


def unwrap_tag(v: object) -> str:
    if isinstance(v, dict) and "tag" in v:
        tag = v["tag"]
        if isinstance(tag, str):
            return tag
    if isinstance(v, str):
        return v
    raise TypeError(f"Expected ITF sum tag, got {v!r}")


def validate_last_action(act: object, idx: int) -> str:
    if not isinstance(act, dict) or "tag" not in act or "value" not in act:
        raise AssertionError(f"State {idx}: malformed lastAction {act!r}")
    tag = act["tag"]
    val = act["value"]
    if tag not in EXPECTED_ACTION_TAGS:
        raise AssertionError(f"State {idx}: unknown lastAction tag {tag!r}")
    if idx == 0 and tag != "ActInit":
        raise AssertionError(f"State 0 must have lastAction ActInit, got {tag!r}")

    if tag in {
        "ActInit",
        "ActPrepareConfigEpoch",
        "ActCommitConfigEpoch",
        "ActRollbackConfigEpoch",
        "ActStopGenerating",
    }:
        if val != {"#tup": []}:
            raise AssertionError(f"State {idx} {tag}: expected unit value, got {val!r}")
    elif tag == "ActOriginateEvent":
        assert isinstance(val, dict) and {"src", "evId", "scope", "isP0"} <= set(val.keys())
    elif tag in {"ActSyncViaNegentropy", "ActMicroAnchorPull"}:
        assert isinstance(val, dict) and {"src", "dst"} <= set(val.keys())
    elif tag == "ActMoveFerry":
        assert isinstance(val, dict) and "targetCell" in val
    elif tag == "ActTransmitQueuedFrame":
        assert isinstance(val, dict) and {"node", "prio", "ch", "toaMs", "utilPct"} <= set(val.keys())
    elif tag == "ActAdvanceCrystalDrift":
        assert isinstance(val, dict) and {"node", "elapsedS", "ppm"} <= set(val.keys())
    elif tag in {"ActRecoverOnDiscovery", "ActEnterDeepSleep"}:
        assert isinstance(val, dict) and "node" in val
    elif tag in {"ActAcquireSleepLock", "ActReleaseSleepLock"}:
        assert isinstance(val, dict) and {"node", "lockKind"} <= set(val.keys())
    elif tag == "ActAdvanceSleepTimers":
        assert isinstance(val, dict) and "deltaMs" in val
    elif tag == "ActWakeFromDeepSleep":
        assert isinstance(val, dict) and {"node", "rtcValid", "elapsedS"} <= set(val.keys())
    elif tag == "ActExpireWarmState":
        assert isinstance(val, dict) and {"node", "elapsedS"} <= set(val.keys())
    elif tag == "ActExecOwnerControl":
        assert isinstance(val, dict) and {"node", "owner", "cmdSeq", "validSig"} <= set(val.keys())
    elif tag == "ActBridgeToMqtt":
        assert isinstance(val, dict) and {"gw", "evId"} <= set(val.keys())
    else:
        raise AssertionError(f"Unhandled action tag {tag!r}")
    return tag


class TestItfConformanceReplay(unittest.TestCase):
    def test_strict_vars_header_and_invariants_every_state(self) -> None:
        self.assertTrue(ITF_PATH.exists(), f"Missing ITF trace: {ITF_PATH}")
        data = json.loads(ITF_PATH.read_text(encoding="utf-8"))

        # Strict zero-wildcard vars header check
        self.assertEqual(set(data["vars"]), EXPECTED_VARS)
        states = data["states"]
        self.assertGreaterEqual(len(states), 2)

        seen_actions: set[str] = set()
        for idx, st in enumerate(states):
            self.assertEqual(
                set(st.keys()) - {"#meta"},
                EXPECTED_VARS,
                f"State {idx} has unexpected or missing vars",
            )
            seen_actions.add(validate_last_action(st["lastAction"], idx))

            beacon_ms = unwrap_int(st["totalMeshBeaconMsPerMin"])
            self.assertLessEqual(beacon_ms, 300, f"State {idx}: beacon airtime > 0.5%")
            self.assertEqual(beacon_ms, 248, f"State {idx}: micro-anchor must not alter beacon airtime")

            nodes_map = dict(unwrap_map(st["nodes"]))
            can_hear_map = {tuple(pair["#tup"]): bool(val) for pair, val in unwrap_map(st["canHear"])}
            if st["lastAction"]["tag"] == "ActMicroAnchorPull":
                act_val = st["lastAction"]["value"]
                s_ma = bool(nodes_map[act_val["src"]]["isMicroAnchor"])
                d_ma = bool(nodes_map[act_val["dst"]]["isMicroAnchor"])
                self.assertNotEqual(s_ma, d_ma, f"State {idx}: MicroAnchor must pull 1-hop non-MicroAnchor peer")

            event_scopes = {unwrap_int(k): unwrap_tag(v) for k, v in unwrap_map(st["eventScopes"])}
            for bridged_ev in unwrap_set(st["mqttBridgedEvents"]):
                ev_id = unwrap_int(bridged_ev)
                self.assertEqual(
                    event_scopes.get(ev_id),
                    "GlobalBackhaul",
                    f"State {idx}: non-GlobalBackhaul event {ev_id} crossed MQTT",
                )

            for node_id, nst in nodes_map.items():
                assert isinstance(nst, dict)
                airtime_ms = unwrap_int(nst["airtimeWindowMs"])
                self.assertLessEqual(airtime_ms, 20_000, f"State {idx} {node_id}: window cap exceeded")

                last_tx = nst["lastTx"]
                if last_tx["valid"]:
                    tag = unwrap_tag(last_tx["prio"])
                    if tag == "P2_TelemetryOrBackfill":
                        self.assertLess(unwrap_int(last_tx["utilAtTxPct"]), 40)
                        self.assertGreaterEqual(unwrap_int(last_tx["remDcAtTxPct"]), 30)

                for ch_raw, dwell in unwrap_map(nst["channelDwellMs"]):
                    ch = unwrap_int(ch_raw)
                    self.assertGreaterEqual(ch, 0)
                    self.assertLess(ch, 50)
                    self.assertLessEqual(
                        unwrap_int(dwell),
                        400,
                        f"State {idx} {node_id}: US915 400 ms dwell cap exceeded",
                    )

                # Power state & sleep-lock minimum-needed-now checks
                pwr = unwrap_tag(nst["powerState"])
                pwr_rank = POWER_RANK[pwr]
                locks = {unwrap_tag(k): unwrap_int(v) for k, v in unwrap_map(nst["sleepLocks"])}
                for lk, ttl_ms in locks.items():
                    self.assertGreater(ttl_ms, 0)
                    self.assertLessEqual(ttl_ms, 15_000)
                    self.assertGreaterEqual(pwr_rank, LOCK_MIN_RANK[lk])
                if locks:
                    self.assertEqual(pwr_rank, max(LOCK_MIN_RANK[lk] for lk in locks))
                elif not nst["isRepeater"]:
                    self.assertNotEqual(pwr, "Active")

                # Warm/cold TTL & deep-sleep amnesia checks
                warm_valid = bool(nst["warmCacheValid"])
                warm_ttl_s = unwrap_int(nst["warmLeaseTtlS"])
                rtc_valid = bool(nst["rtcValid"])
                vol_valid = bool(nst["volatileNeighborCacheValid"])
                phase = unwrap_tag(nst["phase"])
                self.assertGreaterEqual(warm_ttl_s, 0)
                self.assertLessEqual(warm_ttl_s, 3600)
                if warm_valid:
                    self.assertGreater(warm_ttl_s, 0)
                    self.assertTrue(rtc_valid)
                else:
                    self.assertEqual(warm_ttl_s, 0)
                if pwr in {"DeepSleep", "PowerDown"}:
                    self.assertFalse(vol_valid)
                if not rtc_valid:
                    self.assertFalse(warm_valid)
                    self.assertEqual(warm_ttl_s, 0)
                    self.assertNotEqual(phase, "LocalWorkingSlot")

                # Separated identity & opaque-repeater checks
                dev_id = nst["deviceId"]
                self.assertNotIn(dev_id, ALL_OWNER_IDS)
                owners = set(unwrap_set(nst["authorizedOwners"]))
                self.assertEqual(owners & ALL_DEVICE_IDS, set())
                self.assertGreaterEqual(unwrap_int(nst["ownerAclEpoch"]), 1)
                self.assertGreaterEqual(unwrap_int(nst["lastOwnerCmdSeq"]), 0)
                keys_held = [unwrap_tag(k) for k in unwrap_set(nst["heldPayloadKeys"])]
                if nst["isRepeater"] or nst["isFerry"] or nst["isMicroAnchor"]:
                    self.assertEqual(keys_held, [])
                if nst["isMicroAnchor"]:
                    self.assertFalse(nst["emitsBeacons"])
                    self.assertFalse(nst["isRepeater"])
                    for other_id, other_st in nodes_map.items():
                        if other_st["isMicroAnchor"]:
                            self.assertFalse(can_hear_map.get((node_id, other_id), False))

        self.assertEqual(seen_actions, EXPECTED_ACTION_TAGS, f"Missing actions: {sorted(EXPECTED_ACTION_TAGS - seen_actions)}")


if __name__ == "__main__":
    unittest.main()
