# quiet-triage

**Cut the noise, keep the signal, show your work — entirely offline.**

`quiet-triage` is a local-first companion to `triage-bridge`. It reviews security findings with a locally running model and labels each one: **real issue**, **likely false positive**, or **needs a human** — with a short, evidence-based reason. Nothing is sent to the cloud. Nothing is ever auto-suppressed.

---

## Why this exists

AI security tools find more vulnerabilities, but false positives can add up to 30% extra workload. Practitioners say local models are a top priority (49%) because they cannot send code or findings to a third party. There is also a strong desire for *vetted* open models — not just open weights — with provenance.

`quiet-triage` responds to both: local inference, recorded provenance, and a decision ledger you can audit.

---

## What it does

- Reads `triage-bridge` JSON / SARIF, or plain SARIF from other tools.
- Asks a local model to classify each finding and explain why, in plain language.
- Re-ranks findings by label + confidence. **It never deletes or hides anything.**
- Writes an append-only, hash-chained ledger of every decision.
- Provides `verify-ledger` to detect tampering.
- Includes an evaluation harness with a labeled, synthetic benchmark set.

## What it deliberately does NOT do

- No cloud inference, no API keys, no telemetry.
- No auto-suppression or deletion of findings.
- No training/fine-tuning on user data.
- No exploit code.

---

## Intended users

| User | Use case |
|---|---|
| Small org with no security staff | Reduce an overwhelming finding list to what deserves attention today |
| Regulated team | Keep all analysis on-premises and retain an audit trail |
| OSS maintainer | Triage dependency alerts without uploading code anywhere |
| Researcher | Reproducibly measure false-positive reduction on a labeled set |

---

## Usage

```bash
# Triage findings: ranked report + hash-chained decision ledger
quiet-triage findings.json --out triaged.json --ledger decisions.jsonl --manifest manifests/example.json
quiet-triage findings.sarif --format markdown --out triaged.md --ledger decisions.jsonl --manifest manifests/example.json

# Audit the ledger
quiet-triage verify-ledger decisions.jsonl

# Only models with valid provenance
quiet-triage models list

# Regenerate the benchmark report (from a source checkout)
quiet-triage bench --report bench/results.md --mock
```

`--format` accepts `json` (default), `markdown`, or `sarif`. `--config` points at a JSON file of `Settings` overrides (endpoint, timeout, confidence threshold, prompt cap).

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success (including findings that degraded to `needs_human`) |
| 1 | Input or output error |
| 2 | Configuration, endpoint, or provenance error |
| 3 | Ledger error (write failure or failed verification) |

---

## Project status

**Status: core pipeline and CLI implemented (T-01–T-09).** No accuracy claim is made: the only committed benchmark result comes from the mock predictor and is clearly labeled as such in `bench/results.md`.

---

## How to contribute

Read `AGENTS.md` first. Claim one task from `TASKS.md` and implement only that task. Unit tests mock inference — no test should require a real model or network access.

**Safety:** loopback endpoint only; no auto-suppression; every decision explained; provenance required. See `AGENTS.md` §5.

---

## License

Apache-2.0. Prompt templates and benchmark data must be clearly licensed and synthetic or public.
