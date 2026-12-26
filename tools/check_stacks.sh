#!/usr/bin/env bash
# Build Meshanthrope crates (and any embedded board ELFs under devices/*) with
# LLVM `-Z emit-stack-sizes` into `target/stack-check` and report stack usage.
#
# Adapted from OpenDisplay/Rodie `cargo xtask check-stacks` + `tools/check_stack.py`.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

TOP_N="${TOP_N:-15}"
TARGET_TRIPLE="${STACK_TARGET:-}"

echo "=== Running tools/test_check_stack.py ==="
python3 "$ROOT/tools/test_check_stack.py"

# Prefer ARM Cortex-M4F (`nRF52840`) cross target when installed; fall back to host triple.
if [[ -z "$TARGET_TRIPLE" ]]; then
    if command -v rustup >/dev/null 2>&1 && rustup target list --installed | grep -qx "thumbv7em-none-eabihf"; then
        TARGET_TRIPLE="thumbv7em-none-eabihf"
    else
        TARGET_TRIPLE="$(rustc -vV | awk '/^host:/ { print $2 }')"
    fi
fi

echo "=== Building #![no_std] crates with -Z emit-stack-sizes (target: $TARGET_TRIPLE) ==="
RUSTC_BOOTSTRAP=1 cargo build \
    --locked \
    --release \
    --target "$TARGET_TRIPLE" \
    --target-dir "$ROOT/target/stack-check" \
    --config "target.${TARGET_TRIPLE}.rustflags=[\"-Z\",\"emit-stack-sizes\"]" \
    -p meshanthrope-core \
    -p meshanthrope-crypto \
    -p mesh-forwarding-api \
    -p meshtastic-forwarding

DEPS_DIR="$ROOT/target/stack-check/$TARGET_TRIPLE/release"
for crate in meshanthrope_core meshanthrope_crypto mesh_forwarding_api meshtastic_forwarding; do
    rlib_path="$DEPS_DIR/lib${crate}.rlib"
    if [[ -f "$rlib_path" ]]; then
        python3 "$ROOT/tools/check_stack.py" "$rlib_path" \
            --top "$TOP_N" \
            --filter "${crate}::" \
            --label "${crate} ($TARGET_TRIPLE)"
    fi
done

# Audit host `mesh-sim` binary top frames if requested or on host builds.
HOST_TRIPLE="$(rustc -vV | awk '/^host:/ { print $2 }')"
echo "=== Building mesh-sim with -Z emit-stack-sizes (target: $HOST_TRIPLE) ==="
RUSTC_BOOTSTRAP=1 cargo build \
    --locked \
    --release \
    --target "$HOST_TRIPLE" \
    --target-dir "$ROOT/target/stack-check" \
    --config "target.${HOST_TRIPLE}.rustflags=[\"-Z\",\"emit-stack-sizes\"]" \
    -p mesh-sim

MESH_SIM_BIN="$ROOT/target/stack-check/$HOST_TRIPLE/release/mesh-sim"
if [[ -f "$MESH_SIM_BIN" ]]; then
    python3 "$ROOT/tools/check_stack.py" "$MESH_SIM_BIN" \
        --top "$TOP_N" \
        --filter "meshanthrope" \
        --label "mesh-sim::meshanthrope* ($HOST_TRIPLE)"
    python3 "$ROOT/tools/check_stack.py" "$MESH_SIM_BIN" \
        --top "$TOP_N" \
        --filter "mesh_sim::" \
        --label "mesh-sim ($HOST_TRIPLE)"
fi

# Audit any standalone embedded firmware crates under `devices/*` once Phase 3 lands.
if [[ -d "$ROOT/devices" ]]; then
    for board_manifest in "$ROOT"/devices/*/Cargo.toml; do
        [[ -f "$board_manifest" ]] || continue
        board_dir="$(dirname "$board_manifest")"
        board_name="$(basename "$board_dir")"
        echo "=== Embedded ELF stack check: $board_name ==="
        for elf in "$board_dir"/target/stack-check/*/release/* "$board_dir"/target/*/release/*; do
            if [[ -f "$elf" && -x "$elf" && "$elf" != *.d && "$elf" != *.rlib ]]; then
                python3 "$ROOT/tools/check_stack.py" "$elf" \
                    --label "$board_name" \
                    --allow-generic-roots
                break
            fi
        done
    done
fi
