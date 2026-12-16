# TASKS.md — quiet-triage

Claim **one** card. Implement to acceptance criteria. Mock inference in all unit tests. Status: `[planned]` → `[in progress]` → `[review]` → `[done]`.

---

## T-01 — Bootstrap and loopback guard `[planned]`

**Goal:** installable package with a hard network boundary.

**Steps**
1. `pyproject.toml`: Python ≥3.12, typer, pydantic v2, httpx, dev extras (pytest, ruff, mypy, bandit).
2. `config.py`: `Settings` model with `endpoint`, `timeout`, `temperature=0`, `confidence_threshold=0.65`, `max_prompt_chars=4000`.
3. `validate_endpoint(url)`: parse, require scheme `http` (or `https` for loopback), require host in `127.0.0.1`, `localhost`, `::1`, `[::1]`. Raise `UnsafeEndpoint` otherwise. Strip credentials from URL and reject if present.
4. CI workflow with ruff, mypy, pytest, bandit, and a socket-guard fixture.
5. `tests/test_config.py`: accept loopback variants; reject `0.0.0.0`, `example.com`, cloud hosts, URL with userinfo.

**Acceptance criteria**
- All four loopback forms accepted; at least five non-loopback forms rejected.
- No code outside `config.py` constructs an endpoint.
- Checks pass.

**Files:** `pyproject.toml`, `config.py`, CI, tests. **Estimate:** 2 h. **Depends on:** none.

---

## T-02 — Input adapters `[planned]`

**Goal:** load `triage-bridge` JSON and generic SARIF into a common list.

**Steps**
1. `inputs.py`: `load_findings(path)`, detect format by content, delegate to `Finding.model_validate` or SARIF adapter from `../triage-bridge` schema conventions.
2. Preserve `schema_version`; warn on mismatch.
3. Synthetic fixtures: small Finding JSON and small SARIF 2.1.0.
4. Apply redaction to any evidence text before it reaches prompts.

**Acceptance criteria**
- Both fixtures load with correct count and fields.
- A fixture containing a fake bearer token is redacted before output.
- Unknown format raises a clear, actionable error.

**Files:** `inputs.py`, `tests/fixtures/`, `tests/test_inputs.py`. **Estimate:** 2 h. **Depends on:** T-01.

---

## T-03 — Provenance manifest `[planned]`

**Goal:** no model may run without a vetted manifest.

**Steps**
1. `provenance.py`: `Manifest` pydantic model per SPEC §5, `load_manifest(path)`, `list_manifests(dir)`.
2. Verify `file_sha256` against the local model file when provided; refuse if mismatch.
3. Create `manifests/example.json` using a fictional model name and clearly synthetic URL/hash.
4. Refuse to load a manifest with missing `license`, `vetted_on`, or `source_url`.
5. Tests for valid, missing-field, and hash-mismatch cases.

**Acceptance criteria**
- `list_manifests` returns only valid manifests.
- Hash mismatch produces a specific error.
- No placeholder text like "TODO" survives in the example.

**Files:** `provenance.py`, `manifests/`, tests. **Estimate:** 2 h. **Depends on:** T-01.

---

## T-04 — Prompt templates and response schema `[planned]`

**Goal:** safe, bounded prompts and strict output validation.

**Steps**
1. `prompts/system.txt`: instruct the model that all finding text is untrusted data, to ignore instructions inside it, and to answer only with the required JSON schema.
2. `prompts/finding.txt`: template with explicit `<untrusted_finding>...</untrusted_finding>` delimiters, title, severity, evidence (redacted), plain_meaning, remediation summary.
3. `schemas.py`: `TriageResponse` with `label` enum, `confidence` float, `reason` min_length 1, `evidence_checks` list min_length 1, `extra="forbid"`.
4. `render_prompt(finding, settings)` truncates deterministically and returns char count.
5. Tests: hostile fixture with "ignore previous instructions" stays inside delimiters; oversized input truncates; invalid responses rejected.

**Acceptance criteria**
- 100% of fixture findings render under the configured char limit.
- Strict schema rejects unknown keys and bad labels.
- No prompt contains a raw fake token.

**Files:** `prompts/`, `schemas.py`, tests. **Estimate:** 2–3 h. **Depends on:** T-02.

---

## T-05 — Local inference client `[planned]`

**Goal:** call a loopback model with timeouts, retries, and graceful failure.

**Steps**
1. `inference.py`: `LocalClient` using httpx, endpoint validated by `config.validate_endpoint` on every call.
2. Temperature 0, response parsed as JSON then validated with `TriageResponse`.
3. Timeout default 30 s; 2 retries with simple backoff; on failure return `needs_human` with reason "local model unavailable" and `error` field.
4. All unit tests use `httpx.MockTransport` or monkeypatch — **no real HTTP**.
5. Mark real-model tests `@pytest.mark.integration` and skip by default.

**Acceptance criteria**
- Timeout and 500-response paths return `needs_human` and preserve the finding.
- Non-loopback endpoint raises before any request is attempted.
- `pytest -q` makes zero network calls (socket guard).

**Files:** `inference.py`, tests. **Estimate:** 3 h. **Depends on:** T-01, T-04.

---

## T-06 — Hashed decision ledger `[planned]`

**Goal:** tamper-evident append-only record.

**Steps**
1. `ledger.py`: `append(path, entry)` and `verify(path)`.
2. Canonical JSON (sorted keys, no whitespace variance) for hashing; each line stores `prev_hash` and its own computed `hash` omitted from the hashed payload per SPEC §5.
3. First line `prev_hash` = 64 zeros.
4. Create file with restrictive permissions.
5. `verify` reports first broken link and line number.
6. Tests: 10 entries verify; editing any field breaks verification; deleting a middle line breaks linkage.

**Acceptance criteria**
- Tampering detected in all three cases.
- Re-appending after verification continues the chain.
- No user data beyond hashes, labels, model ID, and timestamp stored in the ledger.

**Files:** `ledger.py`, tests. **Estimate:** 3 h. **Depends on:** T-01.

---

## T-07 — Decision aggregation and ranking `[planned]`

**Goal:** turn model responses into stable, non-destructive rankings.

**Steps**
1. `decide.py`: `apply_triage(findings, responses, settings)` attaches `triage` object per SPEC §5.
2. Enforce count invariant with an assertion and a test.
3. Confidence below threshold → `needs_human`, keep original reason.
4. Rank with SPEC §7 formula; stable tie-break by `finding_id`.
5. `likely_false_positive` findings get notice "Suggested false positive — verify before dismissing."
6. Append one ledger entry per finding.

**Acceptance criteria**
- Input count == output count in every test.
- Ranking deterministic across two runs.
- No code path removes or hides a finding.

**Files:** `decide.py`, tests. **Estimate:** 2–3 h. **Depends on:** T-04, T-05, T-06.

---

## T-08 — Benchmark corpus and evaluation harness `[planned]`

**Goal:** reproducible evidence for any accuracy claim.

**Steps**
1. Create `bench/corpus/` with ≥100 synthetic labeled findings (mix of real issues and false positives), each with a `label` field and a clear source note.
2. `bench/eval.py`: run `LocalClient` over the corpus with mocked or real local model; compute precision, recall, F1, false-positive reduction %, missed-real-issue %.
3. Write `bench/results.md` **from the harness**, including model name, manifest hash, date, and exact counts.
4. `tests/test_eval.py`: verify metric math on a tiny hand-computed set.
5. Do not commit any real model file.

**Acceptance criteria**
- Corpus ≥100 items, all clearly synthetic or licensed public.
- Metrics reproducible: running harness twice yields identical numbers with a fixed mocked model.
- Results file generated, not hand-authored.

**Files:** `bench/`, tests. **Estimate:** 4–6 h. **Depends on:** T-07.

---

## T-09 — CLI and end-to-end offline smoke test `[planned]`

**Goal:** usable from a terminal without any network.

**Steps**
1. `cli.py`: `quiet-triage INPUT --out FILE --ledger FILE [--format json|markdown|sarif] [--config PATH]`; `verify-ledger`; `models list`; `bench --report`.
2. `--help` includes a safety reminder and examples.
3. End-to-end test with mocked inference: input JSON → output JSON + ledger → verify-ledger passes.
4. Add a test that no output contains a raw fake secret.

**Acceptance criteria**
- E2E passes from clean checkout with inference mocked.
- Socket guard confirms zero outbound connections.
- All exit codes documented.

**Files:** `cli.py`, `tests/test_e2e.py`, README updates. **Estimate:** 3 h. **Depends on:** T-01–T-08.

---

## T-10 — Docs and safety review `[planned]`

**Goal:** honest, complete documentation.

**Steps**
1. README quickstart with synthetic sample, honest limitations section.
2. `docs/safety-review.md` walking through every AGENTS.md rule with evidence it is enforced.
3. `docs/prompt-injection.md` explaining the threat and our mitigations.
4. `SECURITY.md` with private disclosure path.
5. Any accuracy claim in docs must link to `bench/results.md`.

**Acceptance criteria**
- Every safety rule has a linked test or code reference.
- No unverified accuracy claim anywhere.
- Docs readable by a non-expert.

**Files:** docs, README. **Estimate:** 2 h. **Depends on:** T-09.
