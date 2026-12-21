#!/usr/bin/env bash
set -euo pipefail

# Minimal smoke test for ACLGuard mock CLI
# - builds
# - runs mock subcommands
# - validates JSON output shape

echo "[*] Building..."
make clean && make

echo "[*] Running mock status..."
OUT="$(./aclguard --mock status --json)"
grep -q '"summary"' <<<"$OUT"
grep -q '"data"' <<<"$OUT"

echo "[*] Running mock alerts..."
OUT="$(./aclguard --mock alerts --recent --json)"
grep -q '"summary"' <<<"$OUT"
grep -q '"recent"' <<<"$OUT"

echo "[*] Running mock correlate..."
OUT="$(./aclguard --mock correlate --attack kerberoasting --json)"
grep -q '"summary"' <<<"$OUT"
grep -q '"incident_id"' <<<"$OUT"

echo "[*] Running mock analyze..."
OUT="$(./aclguard --mock analyze --incident latest --json)"
grep -q '"summary"' <<<"$OUT"
grep -q '"title"' <<<"$OUT"

echo "[*] Running mock metrics..."
OUT="$(./aclguard --mock metrics --throughput --json)"
grep -q '"summary"' <<<"$OUT"
grep -q '"metric"' <<<"$OUT"

echo "[*] Running simulation script..."
python3 scripts/simulate_kerberoasting.py >/dev/null
OUT="$(./aclguard --mock alerts --recent --json)"
grep -q "AL-1004" <<<"$OUT"

# exit success (so test doesn't fail your CI by default)
exit 0
