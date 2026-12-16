# ROADMAP.md — quiet-triage

Sequential. The benchmark milestone is the gate for any public accuracy claim.

---

## M0 — Foundation *(T-01, T-02, T-03)*

**Deliverables:** installable package, config with loopback guard, input adapters for Finding JSON and SARIF, provenance manifest schema + validator, example manifest.

**Exit gate**
- Test proves a non-loopback endpoint is rejected.
- Valid example manifest passes; one missing required field fails clearly.
- 2 synthetic inputs load into `Finding` objects.
- All standard checks pass.

---

## M1 — Prompt & inference boundary *(T-04, T-05)*

**Deliverables:** prompt templates with untrusted-data delimiters, strict response schema, local inference client with timeout/retry, fully mocked tests.

**Exit gate**
- 100% of mocked responses validate or are rejected with a clear reason.
- Timeout and failure produce `needs_human`, never a dropped finding.
- No test makes a real HTTP call.
- A hostile fixture containing "ignore previous instructions" is treated as data.

---

## M2 — Decisions & ledger *(T-06, T-07)*

**Deliverables:** hashed JSONL ledger, `verify-ledger`, label aggregation, confidence threshold, re-ranking that preserves all findings.

**Exit gate**
- Tampering with any line is detected by `verify-ledger`.
- Input count == output count in all tests.
- Below-threshold labels become `needs_human`.
- Ranking is stable across repeated runs.

---

## M3 — Benchmark *(T-08)*

**Deliverables:** ≥100 labeled synthetic findings, `bench/eval.py`, generated `bench/results.md`.

**Exit gate**
- Metrics computed from committed harness, not by hand.
- Documented precision/recall and false-positive reduction for at least one vetted model.
- If targets (≥30% reduction, ≤2% missed) are not met, README says so plainly and no accuracy claim is made.

---

## M4 — CLI & pilot *(T-09, T-10)*

**Deliverables:** full CLI, end-to-end offline smoke test, safety review, pilot notes.

**Exit gate**
- A user can run it from README alone on a synthetic sample.
- Socket guard test confirms zero outbound connections.
- AGENTS.md safety checklist reviewed and signed off in `docs/safety-review.md`.

---

## M5 — Future *(unassigned)*

Localization of reasons; alternative local backends; plugin rule sets for domain-specific triage; optional human feedback capture (stored locally, never uploaded).

---

## Dependency graph

```
triage-bridge M2 (schema) ──┐
                            ├──► M0 ──► M1 ──► M2 ──► M3 ──► M4
provenance manifest ────────┘
```
