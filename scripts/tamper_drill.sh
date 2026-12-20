#!/usr/bin/env bash
# Offline verification + 1-byte tamper drill against sample-bundle/ (zero network calls).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="${PYTHON:-$REPO_ROOT/.venv/bin/python}"
if [[ ! -x "$PYTHON" ]]; then
  PYTHON="python3"
fi

SAMPLE="$REPO_ROOT/sample-bundle"
BUNDLE="$SAMPLE/bundle"
LEDGER_KEYS="$SAMPLE/keys/ledger-public-keys.json"
CLIENT_KEYS="$SAMPLE/keys/client-public-keys.json"
HELD_ACKS="$SAMPLE/keys/held-acks.jsonl"
REVEAL_DIR="$SAMPLE/reveal"
RUN_ID="noca-task-001"

echo "=== 1. Offline Bundle Verification (C1 + C2 + Held Acks) ==="
"$PYTHON" -m ample_replay.verify bundle \
  --keys "$LEDGER_KEYS" \
  --client-keys "$CLIENT_KEYS" \
  --held-acks "$HELD_ACKS" \
  "$BUNDLE"

echo ""
echo "=== 2. Offline Multi-Step Agent Run Walk ==="
"$PYTHON" -m ample_replay.verify agent-run \
  --keys "$LEDGER_KEYS" \
  --client-keys "$CLIENT_KEYS" \
  --held-acks "$HELD_ACKS" \
  --run "$RUN_ID" \
  --manifest "$REVEAL_DIR/manifest.json" \
  "$BUNDLE"

echo ""
echo "=== 3. Selective Reveal Check (Single Committed Part) ==="
"$PYTHON" -m ample_replay.verify reveal-call \
  --receipt "$SAMPLE/sample-reveal-receipt.f1" \
  --part parsed_answer \
  --data-file "$REVEAL_DIR/s1-parsed_answer.json" \
  --salt-file "$REVEAL_DIR/s1-parsed_answer.salt"

echo ""
echo "=== 4. 1-Byte Tamper Drill (Bundle + Selective Reveal) ==="
"$PYTHON" -m ample_noca_demo.cli tamper-drill \
  --bundle "$BUNDLE" \
  --keys "$LEDGER_KEYS" \
  --client-keys "$CLIENT_KEYS" \
  --reveal-dir "$REVEAL_DIR" \
  --run-id "$RUN_ID"

echo ""
echo "All offline verification checks and 1-byte tamper drills passed."
