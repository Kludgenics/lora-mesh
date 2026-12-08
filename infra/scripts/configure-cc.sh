#!/usr/bin/env bash
set -euo pipefail

# Prefer the runner's native compiler; Zig is only needed on minimal images.
if ! command -v cc >/dev/null; then
  mkdir -p "$RUNNER_TEMP/cc-bin"
  ln -sf "$GITHUB_WORKSPACE/infra/scripts/zig-cc.py" "$RUNNER_TEMP/cc-bin/cc"
  echo "$RUNNER_TEMP/cc-bin" >> "$GITHUB_PATH"
fi
