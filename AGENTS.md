# AGENTS.md — quiet-triage

**Authoritative instructions for any agent working here. Conflicts: this file wins.**

---

## 1. Mission

Build a **local-first** tool that reviews security findings and labels each as `real_issue`, `likely_false_positive`, or `needs_human`, with a short reason. Nothing leaves the user's machine. Every decision goes into a tamper-evident ledger.

One-sentence product: *"Cut the noise, keep the signal, and show your work — entirely offline."*

This tool consumes `triage-bridge` JSON/SARIF output (or plain SARIF from any tool). It is the response to a documented community need: AI tools find more issues but false positives add up to 30% extra workload, and 49% of practitioners want effective local models.

---

## 2. Scope guard

**IN SCOPE**
- Local inference via llama.cpp / Ollama-compatible HTTP endpoint on `127.0.0.1`.
- Re-ranking, explaining, and labeling findings; never deleting them.
- A signed/ hashed JSONL decision ledger.
- An evaluation harness over a labeled, synthetic/public benchmark set.
- Prompt templates, provenance manifests, docs.

**OUT OF SCOPE — do not add**
- Any network call to a remote model API (no cloud inference, not even as an option in v1).
- Auto-suppression or deletion of findings.
- Training or fine-tuning on user data.
- Exploit code, payload generation, or offensive actions.
- Sending telemetry, prompts, or findings anywhere.
- Claiming the model is "accurate" without measured benchmark results.

If asked to do any of these: **stop and ask a human.**

---

## 3. Technical conventions

| Area | Decision |
|---|---|
| Language | Python 3.12+ |
| Layout | `src/quiet_triage/`, `tests/`, `prompts/`, `bench/` |
| CLI | `typer` |
| Data | `pydantic` v2; consumes `triage-bridge` Finding JSON and SARIF |
| Inference | Local HTTP endpoint (`http://127.0.0.1:11434` default), configurable, must be loopback |
| Ledger | Append-only JSONL, each line includes SHA-256 hash chaining to the previous line |
| Testing | `pytest`; inference is mocked in unit tests; real model only in opt-in integration tests |
| Lint | `ruff check` + `ruff format --check` + `mypy --strict src` |
| License | Apache-2.0 |

**Commands:**
```bash
pip install -e ".[dev]"
ruff check src tests && ruff format --check src tests
mypy --strict src
pytest -q                       # fully mocked, offline
pytest -m integration          # opt-in, needs a local model
quiet-triage --help
```

---

## 4. Working protocol

1. Read `AGENTS.md`, `README.md`, `SPEC.md`, `ROADMAP.md`, `TASKS.md`.
2. Claim **one** task ID from `TASKS.md`; announce it.
3. Branch `task/T-0X-short-name`; touch only that task's files.
4. Tests first where practical. Never assert model output without a seeded/mocked response.
5. Run all checks. Update the task status to `[review]`.
6. Stop at the boundary.

**Commit style:** `T-04: add hashed decision ledger` — task ID prefix, under 72 chars.

---

## 5. Non-negotiable rules

1. **Loopback only.** Validate that the inference endpoint host is `127.0.0.1`, `localhost`, or `::1`. Refuse any other host.
2. **No auto-suppression.** A "likely false positive" label never removes or hides a finding — it only changes sort order.
3. **Show the reason.** Every label must be accompanied by a one-to-three sentence explanation tied to the evidence.
4. **Confidence is not certainty.** Always print confidence with the label; flag anything below the configured threshold for human review.
5. **Provenance required.** A model may not be used unless a manifest records its name, version, SHA-256 hash (if a local file), license, source URL, and the date it was vetted. No manifest → refuse to run.
6. **Bench before claiming.** No README claim about false-positive reduction without a reproducible `bench/` result.
7. **No user data in fixtures.** Benchmark items come from synthetic examples or clearly licensed public data.
8. **Ledger integrity.** Every entry hashes the previous entry; any tampering must be detectable by `quiet-triage verify-ledger`.

---

## 6. Definition of done

- [ ] Task acceptance criteria all met.
- [ ] Tests pass with inference mocked; no test requires network or a real model.
- [ ] `ruff`, format check, `mypy --strict`, `pytest` all pass.
- [ ] No auto-suppression path exists.
- [ ] No non-loopback endpoint accepted.
- [ ] Docs updated for any user-visible change.
- [ ] Task status moved to `[review]`.

---

## 7. Task dispatch

| ID | Task | Primary files |
|---|---|---|
| T-01 | Project bootstrap + loopback guard | `pyproject.toml`, `config.py`, `tests/test_config.py` |
| T-02 | Input adapters (Finding JSON + SARIF) | `inputs.py`, fixtures, tests |
| T-03 | Provenance manifest schema + validator | `provenance.py`, `manifests/example.json`, tests |
| T-04 | Prompt templates + response schema | `prompts/`, `schemas.py`, tests |
| T-05 | Local inference client (mocked in tests) | `inference.py`, tests |
| T-06 | Hashed decision ledger + verify command | `ledger.py`, tests |
| T-07 | Label aggregation + confidence thresholds | `decide.py`, tests |
| T-08 | Labeled benchmark corpus + evaluation harness | `bench/`, `tests/test_eval.py` |
| T-09 | CLI wiring + end-to-end offline smoke test | `cli.py`, `tests/test_e2e.py` |
| T-10 | Docs, safety review, pilot notes | `README.md`, `docs/` |

---

## 8. Stop conditions

- A proposed feature requires a cloud API key.
- A benchmark result would require sending findings off-machine.
- A model has no provenance manifest.
- A task asks to remove or hide findings automatically.
- You find a real vulnerability in a dependency — report privately.

---

## 9. Vocabulary

| Term | Meaning here |
|---|---|
| Label | `real_issue`, `likely_false_positive`, or `needs_human` |
| Ledger | Append-only log of every model decision with hash chaining |
| Provenance | Record of where a model came from and how it was vetted |
| Threshold | Confidence below which a finding goes to `needs_human` |
| Benchmark | Labeled set of findings used to measure false-positive reduction |
