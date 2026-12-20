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

## Quick start

Requires Python 3.12+ and a local model server that speaks the OpenAI-compatible chat API (Ollama and llama.cpp both do).

```bash
pip install -e ".[dev]"

# 1. A tiny synthetic input
cat > demo.json <<'EOF'
{
  "schema_version": "1.0",
  "findings": [
    {
      "id": "demo-1",
      "source_tool": "demo",
      "title": "SQL injection in the login handler",
      "severity": "high",
      "evidence_redacted": "db.py:10: cursor.execute('SELECT * FROM users WHERE name = ' + name)",
      "plain_meaning": "User input is concatenated into a SQL query.",
      "remediation": { "summary": "Use parameterized queries." }
    }
  ]
}
EOF

# 2. Describe your model (copy the example and fill in real details)
cp manifests/example.json manifests/my-model.json

# 3. Run it (start Ollama or llama.cpp first)
quiet-triage demo.json --out triaged.json --ledger decisions.jsonl --manifest manifests/my-model.json

# 4. Audit the decision history
quiet-triage verify-ledger decisions.jsonl
```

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

## Limitations

- **Unmeasured accuracy.** No benchmark has been run against a real model yet. `bench/results.md` is mock output and is not evidence of accuracy.
- **A triage aid, not an oracle.** `needs_human` is a normal outcome, and `likely_false_positive` is a suggestion for a person, never a dismissal.
- **Prompt injection is mitigated, not solved.** See `docs/prompt-injection.md`.
- **You need your own local model.** quiet-triage bundles no model; it talks to an OpenAI-compatible server on loopback.
- **Synthetic benchmark.** The corpus is synthetic, so real-world performance may differ.
- **English prompts.** The prompt templates are English-only for now.
- **No UI or history beyond the ledger.** Output is JSON, Markdown, or SARIF.
- **Not a scanner.** It consumes findings from other tools.

---

## Documentation

- [`docs/safety-review.md`](docs/safety-review.md) — every safety rule with its enforcement point and tests
- [`docs/prompt-injection.md`](docs/prompt-injection.md) — the threat and the mitigations
- [`SECURITY.md`](SECURITY.md) — private vulnerability disclosure

---

## How to contribute

Read `AGENTS.md` first. Claim one task from `TASKS.md` and implement only that task. Unit tests mock inference — no test should require a real model or network access.

**Safety:** loopback endpoint only; no auto-suppression; every decision explained; provenance required. See `AGENTS.md` §5.

---

## License

Apache-2.0. Prompt templates and benchmark data must be clearly licensed and synthetic or public.
