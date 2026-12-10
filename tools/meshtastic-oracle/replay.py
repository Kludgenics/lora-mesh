#!/usr/bin/env python3
"""Replay a recorded decoded Meshtastic oracle case against the Rust agent.

The optional external oracle is not a dependency of this program. It must run
independently and supply a capture in the versioned JSON format.
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("--probe", type=Path, default=Path("target/debug/examples/meshtastic_stdio"))
    args = parser.parse_args()
    capture = json.loads(args.capture.read_text(encoding="utf-8"))
    if capture.get("schema") != 1 or capture.get("observation") != "decoded_simulator_tx":
        raise ValueError("unsupported oracle capture schema or observation")
    events = capture["input_events"]
    expected = capture["expected_transmissions"]
    if not isinstance(events, list) or not events or not isinstance(expected, list):
        raise ValueError("capture must contain input events and expected transmissions")
    lines = "".join(json.dumps(event, separators=(",", ":")) + "\n" for event in events)
    try:
        completed = subprocess.run(
            [str(args.probe.resolve())], input=lines, text=True, capture_output=True, check=False, timeout=30
        )
    except subprocess.TimeoutExpired:
        print("probe exceeded 30 seconds", file=sys.stderr)
        return 1
    if completed.returncode:
        print(completed.stderr, file=sys.stderr)
        return completed.returncode
    responses = [json.loads(line) for line in completed.stdout.splitlines()]
    if len(responses) != len(events) or not all(response.get("ok") is True for response in responses):
        print(f"probe failed or returned an unexpected number of responses: {responses}", file=sys.stderr)
        return 1
    actual = [effect for response in responses for effect in response["effects"] if effect["kind"] == "transmit"]
    if actual != expected:
        print("oracle mismatch", file=sys.stderr)
        print("expected:", json.dumps(expected, sort_keys=True), file=sys.stderr)
        print("actual:  ", json.dumps(actual, sort_keys=True), file=sys.stderr)
        return 1
    print(f"matched {len(actual)} decoded transmission(s) against {capture['oracle']['description']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
