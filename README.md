# Ample + NVIDIA NOCA Demo

> **Standalone open-source demo (Apache-2.0).** Shows how to add tamper-evident external receipts and offline audit verification to [NVIDIA Open Computer Agent (NOCA)](https://github.com/NVIDIA/NOCA) — without changing NOCA, OpenShell, or Ample core.

---

## What this demo does

When an AI agent clicks buttons, runs commands, or asks a human for approval using NVIDIA NOCA, NOCA keeps its own local task log inside the sandbox (`tasks.sqlite3`). That log is great for debugging, but it has two limits:

1. **It disappears when the sandbox is deleted.** Once you tear down the OpenShell sandbox, the local task log is gone.
2. **It only covers NOCA's built-in agent loop.** If someone uses NOCA Lite mode, Codex, or another agent against NOCA's target controllers, those runs don't get the same built-in audit trail.

This demo sits **outside** NOCA's sandbox and creates a permanent, tamper-evident record of what happened — including model calls, human approvals, and controller actions. Even after the sandbox is destroyed, anyone can verify the record completely offline and immediately see if even a single byte was altered.

---

## How it works (3 simple pieces)

Think of this demo as three lightweight observers sitting outside NOCA's sandbox:

1. **Model Shim (`model-shim`)** — Sits behind NOCA's host model router. Every prompt sent to the model and every reply coming back gets turned into a tamper-evident, hash-chained receipt.
2. **Controller Proxy (`controller-proxy`)** — Sits in front of NOCA's HTTPS target controllers (Computer `:8000`, Browser `:8001`, Terminal `:8002`). Whether the caller is NOCA Native, NOCA Lite, Codex, or a custom script, every action and screenshot hash is recorded outside the sandbox. It also keeps the real target controller password on the host so the sandbox never holds it.
3. **Host Approval Wrapper & Exporter (`approve` and `export-task`)** — Wraps `noca task respond` on the operator's machine so human "approve / deny" decisions are recorded in tamper-evident receipts from the host, and exports NOCA's `tasks.sqlite3` read-only. A built-in cross-check compares what the sandbox *claims* happened against what the host and controller proxy actually saw, flagging any forged approvals or observations.

---

## How the Ample part works

Ample acts like a tamper-evident black box flight recorder for AI runs, built on three simple ideas:

- **No plaintext on the ledger (Commitments) + Optional Local Plaintext Log:** Instead of sending raw prompts, answers, or screenshots to the ledger, Ample creates a salted SHA-256 fingerprint ("commitment") of each piece. The ledger stores only those fingerprints and metadata. If an auditor needs to inspect one specific prompt or answer later, you can reveal *just that one piece* along with its salt — the auditor checks that it matches the fingerprint without seeing the rest of the run.
  - **Want readable plaintext logs like NOCA's own `audit.py`?** Just like NOCA keeps readable (secret-redacted) plaintext chat/event logs inside the sandbox, this demo also writes a **host-side readable plaintext log** (`plaintext-log.jsonl`, strictly outside `bundle/`, saved `0600` when running live) that records every model turn, human approval, controller call, and exported NOCA event while automatically redacting Bearer tokens, API keys, passwords, and raw base64 screenshots — so your readable logs survive sandbox deletion too.
- **Tamper-evident chain (Client Auth + Hash Chain):** Every receipt is authenticated with your client key (proving *who* recorded it) and linked to the previous receipt in a tamper-evident hash chain (proving *nothing was edited, inserted, or deleted* after the fact). Change even 1 byte in a receipt or a revealed file and verification immediately fails.
- **Offline verification:** At the end of a run, you export a self-contained folder (`bundle/`) plus public keys. Anyone can check it with Ample's zero-dependency open-source verifier (`ample-receipts-verifier`) on an air-gapped machine — no server, no database, and no internet needed. It also generates a single-file HTML audit report with zero JavaScript.

**Demo mode vs. Production Ample:**
- This repo includes a small local demo ledger so you can run everything in 2 minutes with zero setup. That gives you **client key authentication (C1)** and a **tamper-evident hash chain (C2)**.
- Pointing the exact same CLI at the Ample receipts service automatically adds **trusted third-party timestamps (C3, RFC 3161 TSA)** and **write-once object storage (C4, e.g. S3 Object Lock)** — with no code changes here.

*(Closing invariant: **Tamper-evident, not tamper-proof.** Ample cannot stop someone from modifying a file, but it makes any modification mathematically obvious during verification.)*

---

## Quick start

### Option 1: Try offline verification in 30 seconds (no setup)

This repo already includes a pre-generated sample export in [`sample-bundle/`](sample-bundle/) (public keys, bundle, sample reveals, and an offline HTML report — no private keys or secrets).

Run the included script to verify the bundle, check the multi-step run, verify a single selective reveal, and run a 1-byte tamper drill:

```bash
./scripts/tamper_drill.sh
```

You can also open [`sample-bundle/audit-report.html`](sample-bundle/audit-report.html) in any browser to see the offline audit report, or read [`sample-bundle/plaintext-log.jsonl`](sample-bundle/plaintext-log.jsonl) to see the human-readable host log from the run.

### Option 2: Run the full 2-minute live demo locally

Install into a Python 3.12+ virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

*(Note: `pip install -e .` installs `ample-receipts-client` and `ample-receipts-verifier` (`>=0.5.1`) directly from PyPI — no local setup needed.)*

Run the full self-contained scenario (starts all 3 seams over real TLS, runs a 2-step NOCA task with a human approval, exports `tasks.sqlite3`, deletes the sandbox, runs a NOCA Lite call through the proxy, verifies everything offline, and runs the 1-byte tamper drill):

```bash
ample-noca-demo run-demo --out /tmp/my-noca-demo
```

---

## Operating with real NVIDIA NOCA

### 0. Initialize your Ample receipts folder (one-time setup)

Before starting `model-shim` or `controller-proxy`, initialize `~/.ample-noca/receipts` using `ample-receipts init` with your tenant ID, receipts service URL, API key file (`0600`), and out-of-band ledger public keys:

```bash
ample-receipts init \
  --dir ~/.ample-noca/receipts \
  --tenant "$AMPLE_TENANT" \
  --service-url "https://your-receipts-service.example/t/$AMPLE_TENANT" \
  --api-key-file ~/.ample-noca/api-key.txt \
  --ledger-keys ~/.ample-noca/ledger-public-keys.json
```

### 1. Start the Model Shim and point NOCA's router at it

```bash
# Start Seam 1 on the operator host pointing at your model endpoint
ample-noca-demo model-shim \
  --receipts-dir ~/.ample-noca/receipts \
  --upstream-url http://127.0.0.1:8080 \
  --plaintext-log ~/.ample-noca/plaintext-log.jsonl \
  --host 127.0.0.1 --port 8095

# Tell NOCA's host model router to use it
noca router provider create \
  --name ample-demo \
  --type local \
  --base-url http://127.0.0.1:8095
```

### 2. Put the Controller Proxy in front of a NOCA HTTPS controller

```bash
# Generate a local dev TLS cert + CA (or use your own)
ample-noca-demo init-tls --out-dir ~/.ample-noca/tls

# Hash a sandbox-facing token in NOCA's sha256-v1 format (saved as 0600)
printf '%s' "$SANDBOX_TOKEN" | ample-noca-demo hash-token --out ~/.ample-noca/sandbox-tokens.sha256

# Start the TLS reverse proxy in front of NOCA's Computer controller (:8000)
ample-noca-demo controller-proxy \
  --receipts-dir ~/.ample-noca/receipts \
  --controller computer \
  --target workstation-01 \
  --upstream-url https://127.0.0.1:8000 \
  --inbound-token-file ~/.ample-noca/sandbox-tokens.sha256 \
  --upstream-token-file ~/.ample-noca/target-token.secret \
  --upstream-ca-file ~/.ample-noca/tls/ca.pem \
  --tls-cert ~/.ample-noca/tls/server.pem \
  --tls-key ~/.ample-noca/tls/server.key \
  --plaintext-log ~/.ample-noca/plaintext-log.jsonl \
  --host 127.0.0.1 --port 8443
```

### 3. Approve actions from the host & export NOCA tasks

```bash
# Approve or deny a pending NOCA request and seal a host-side receipt
ample-noca-demo approve \
  --receipts-dir ~/.ample-noca/receipts \
  --target workstation-01 \
  --task-id "$TASK_ID" \
  --request-id "$REQUEST_ID" \
  --decision approve

# Export a NOCA task from tasks.sqlite3 (strictly read-only)
ample-noca-demo export-task \
  --receipts-dir ~/.ample-noca/receipts \
  --mode tasks-sqlite \
  --source /path/to/tasks.sqlite3 \
  --task-id "$TASK_ID" \
  --artifacts-root /path/to/artifacts
```

### 4. Verify an exported bundle offline

```bash
# Check full chain, signatures, and held acks + generate offline HTML report
python -m ample_replay.verify bundle \
  --keys keys/ledger-public-keys.json \
  --client-keys keys/client-public-keys.json \
  --held-acks keys/held-acks.jsonl \
  --report audit-report.html \
  bundle/

# Walk a multi-step agent run
python -m ample_replay.verify agent-run \
  --keys keys/ledger-public-keys.json \
  --client-keys keys/client-public-keys.json \
  --held-acks keys/held-acks.jsonl \
  --run noca-task-001 \
  --manifest reveal/manifest.json \
  bundle/

# Verify a single selectively revealed part
python -m ample_replay.verify reveal-call \
  --receipt sample-reveal-receipt.f1 \
  --part parsed_answer \
  --data-file reveal/s1-parsed_answer.json \
  --salt-file reveal/s1-parsed_answer.salt
```

---

## Security built in

- **Strict key & token permissions:** Secret files must be regular files with owner-only `0600` permissions (symlinks and group/world-readable files are refused).
- **Separate tokens & TLS everywhere:** Inbound tokens use NOCA's `sha256-v1` format with constant-time checks; inbound `Authorization` headers are stripped and never forwarded or logged. TLS 1.2+ certificate verification is always on.
- **No SSRF, path escape, or shell injection:** Upstream URLs are pinned at startup, `..` traversal and redirects are blocked, SQLite stores are opened read-only, artifact hashing stays inside `--artifacts-root`, and all CLI calls run with strict argument lists (`shell=False`).

## Running the test suite

```bash
ruff check src/ tests/
pytest -v
```

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
