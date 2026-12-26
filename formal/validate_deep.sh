#!/usr/bin/env bash
# Repeat every required solver check with a longer per-check budget.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

budget=${1:-300}
if [[ "$budget" != 60 && "$budget" != 300 ]] || [[ $# -gt 1 ]]; then
    echo "Usage: bash formal/validate_deep.sh [60|300]" >&2
    exit 2
fi

failures=0
run() {
    printf '\n--- %s ---\n' "$*"
    local start=$SECONDS status=0
    "$@" || status=$?
    printf '%s: exit=%s elapsed=%ss\n' "$1" "$status" "$((SECONDS - start))"
    if (( status != 0 )); then failures=$((failures + 1)); fi
}

for package in meshanthrope-core meshanthrope-apps mesh-forwarding-api meshtastic-forwarding mesh-sim-scoring; do
    run cargo kani -p "$package" -j 2 --output-format=terse -Z unstable-options --harness-timeout "${budget}s"
done
run python3 formal/verify_formal_sync.py --alloy-timeout "$budget"

quint=formal/quint/node_modules/.bin/quint
for model in lora_reconcile lora_inductive_proofs wire_sync_fix_proofs meshtastic_forwarding scoped_records; do
    run "$quint" typecheck "formal/quint/${model}.qnt"
done
for main in ind_regulatory_storm ind_reconcile_ferry_micro ind_power_sleep_config ind_identity_acl; do
    run timeout "${budget}s" "$quint" verify "--main=$main" --inductive-invariant=ind_all --invariant=inv_all \
        --apalache-config=formal/quint/apalache-ci.json formal/quint/lora_inductive_proofs.qnt
done
run timeout "${budget}s" "$quint" verify --apalache-config=formal/quint/apalache-ci.json \
    --max-steps=2 --invariant=inv_all formal/quint/lora_reconcile.qnt
run timeout "${budget}s" "$quint" verify --apalache-config=formal/quint/apalache-ci.json \
    --max-steps=10 --invariant=inv_all formal/quint/meshtastic_forwarding.qnt
run timeout "${budget}s" "$quint" verify --apalache-config=formal/quint/apalache-ci.json \
    --max-steps=6 --invariant=inv_all formal/quint/scoped_records.qnt
run "$quint" test formal/quint/wire_sync_fix_proofs.qnt
run cargo test --workspace

printf '\nDeep validation: %s failed commands (budget %ss per solver check).\n' "$failures" "$budget"
(( failures == 0 ))
