#!/usr/bin/env bash
set -euo pipefail

# Prefer the runner's native compilers; Zig is only needed on minimal images.
need_cc=0
need_gcc=0
command -v cc >/dev/null || need_cc=1
command -v gcc >/dev/null || need_gcc=1
if [ "$need_cc" -eq 1 ] || [ "$need_gcc" -eq 1 ]; then
  mkdir -p "$RUNNER_TEMP/cc-bin"
  [ "$need_cc" -eq 1 ] && ln -sf "$GITHUB_WORKSPACE/infra/scripts/zig-cc.py" "$RUNNER_TEMP/cc-bin/cc"
  [ "$need_gcc" -eq 1 ] && ln -sf "$GITHUB_WORKSPACE/infra/scripts/zig-cc.py" "$RUNNER_TEMP/cc-bin/gcc"
  echo "$RUNNER_TEMP/cc-bin" >> "$GITHUB_PATH"
fi
