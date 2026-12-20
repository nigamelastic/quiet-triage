# Safety review

This document walks through every safety rule in [`AGENTS.md`](../AGENTS.md) §5 (and the scope guard in §2), and shows where each one is enforced and tested. It is written to be checked, not trusted.

Legend: **Code** links to the enforcement point, **Tests** names the tests that would fail if the rule were broken.

---

## 1. Loopback only

**Rule:** the inference endpoint host must be `127.0.0.1`, `localhost`, or `::1`; anything else is refused.

**Code**
- [`validate_endpoint()`](../src/quiet_triage/config.py) parses the URL, allows only `http`/`https`, rejects embedded credentials and query/fragment strings, and accepts a host only if it is `localhost` or an IP address that Python's `ipaddress` marks as loopback.
- [`Settings`](../src/quiet_triage/config.py) validates its endpoint on construction.
- [`LocalClient`](../src/quiet_triage/inference.py) validates in the constructor **and again on every call**, before building the request.
- `httpx.Client(trust_env=False)` stops proxy environment variables from ever routing loopback traffic off the machine.
- The test suite installs an autouse socket guard in [`tests/conftest.py`](../tests/conftest.py): every non-integration test fails if it touches a socket or DNS.

**Tests:** `test_loopback_endpoints_accepted`, `test_non_loopback_endpoints_rejected`, `test_credentials_rejected_even_on_loopback`, `test_invalid_port_rejected` (in [`tests/test_config.py`](../tests/test_config.py)); `test_non_loopback_endpoint_raises_before_any_request`, `test_endpoint_is_revalidated_on_every_call`, `test_client_ignores_proxy_environment` (in [`tests/test_inference.py`](../tests/test_inference.py)).

---

## 2. No auto-suppression

**Rule:** a "likely false positive" label must never remove or hide a finding, only change its sort order.

**Code**
- [`apply_triage()`](../src/quiet_triage/decide.py) maps every input finding to exactly one output finding; it has no delete, filter, or skip path. A postcondition guard refuses to return a different count.
- `likely_false_positive` findings stay in the output with the notice "Suggested false positive — verify before dismissing."
- The CLI serializes every triaged finding to JSON, Markdown, or SARIF; nothing is dropped.

**Tests:** `test_every_finding_survives`, `test_duplicate_findings_are_not_merged`, `test_false_positive_gets_visible_notice` (in [`tests/test_decide.py`](../tests/test_decide.py)).

---

## 3. Show the reason

**Rule:** every label carries a one-to-three-sentence explanation tied to the evidence.

**Code**
- [`TriageResponse`](../src/quiet_triage/schemas.py) requires a non-blank `reason` and at least one `evidence_checks` entry, and forbids unknown fields.
- [`TriageResult`](../src/quiet_triage/decide.py) stores the reason and evidence checks next to the label and confidence, and every output format includes them.

**Tests:** `test_invalid_responses_are_rejected`, `test_missing_fields_are_rejected` (in [`tests/test_schemas.py`](../tests/test_schemas.py)); `test_end_to_end_json_and_ledger` (in [`tests/test_e2e.py`](../tests/test_e2e.py)).

---

## 4. Confidence is not certainty

**Rule:** always show confidence with the label, and send anything below the threshold to human review.

**Code**
- [`apply_triage()`](../src/quiet_triage/decide.py) downgrades any response below `Settings.confidence_threshold` (default 0.65) to `needs_human` while keeping the model's original reason.
- Confidence is part of `TriageResult` and of every report; `needs_human` is a normal outcome, not an error.

**Tests:** `test_low_confidence_becomes_needs_human_and_keeps_reason`, `test_threshold_is_inclusive`, `test_custom_threshold_is_honoured` (in [`tests/test_decide.py`](../tests/test_decide.py)).

---

## 5. Provenance required

**Rule:** no model may be used without a manifest recording name, version, SHA-256 (for local files), license, source URL, and vetting date.

**Code**
- [`load_manifest()`](../src/quiet_triage/provenance.py) requires `model_name`, `version`, `source_url`, `license`, `vetted_on`, and `vetted_by`; it refuses malformed hashes and non-HTTP source URLs, and verifies `file_sha256` against a local model file when one is supplied.
- The CLI's triage command makes `--manifest` mandatory, and the benchmark harness requires `--manifest` unless it runs in mock mode.
- [`manifests/example.json`](../manifests/example.json) is a fictional example, clearly marked as such.

**Tests:** `test_missing_required_field_is_refused`, `test_hash_mismatch_is_refused`, `test_matching_hash_is_accepted`, `test_list_manifests_returns_only_valid_ones` (in [`tests/test_provenance.py`](../tests/test_provenance.py)); `test_missing_manifest_is_refused`, `test_invalid_manifest_is_refused` (in [`tests/test_e2e.py`](../tests/test_e2e.py)).

**Known gap:** `LocalClient` itself takes a model name; provenance is enforced by the CLI and harness around it. Any new entry point must call `load_manifest()` first.

---

## 6. Bench before claiming

**Rule:** no accuracy claim without a reproducible benchmark result.

**Code**
- [`bench/eval.py`](../bench/eval.py) scores a labeled corpus and writes the report itself; [`bench/results.md`](../bench/results.md) is generated, never hand-written.
- The only committed result comes from the deterministic **mock** predictor and is labeled "MOCK MODEL - these numbers are not accuracy evidence".
- The README makes no accuracy claim.

**Tests:** `test_metric_math`, `test_needs_human_is_never_a_dismissal`, `test_mock_metrics_are_reproducible`, `test_report_is_deterministic_for_a_fixed_date` (in [`tests/test_eval.py`](../tests/test_eval.py)).

**Known gap:** the harness has not been run against a real model yet, so there is no measured false-positive reduction.

---

## 7. No user data in fixtures

**Rule:** benchmark and test data must be synthetic or clearly licensed public data.

**Code**
- Every corpus line carries a `source` note saying it is synthetic and not from a real scan or advisory: [`bench/corpus/corpus.jsonl`](../bench/corpus/corpus.jsonl).
- Test fixtures contain only invented findings and obviously fake tokens (`FAKE-TOKEN-FOR-TESTS...`).

**Tests:** `test_corpus_is_large_and_labeled` (in [`tests/test_eval.py`](../tests/test_eval.py)).

---

## 8. Ledger integrity

**Rule:** every ledger entry hashes the previous entry; tampering must be detectable.

**Code**
- [`append()` and `verify()`](../src/quiet_triage/ledger.py) implement SHA-256 hash chaining over canonical JSON, with the first line anchored to 64 zeros. Files are created `0600`.
- Reasons are stored only as `reason_sha256`.
- `quiet-triage verify-ledger` exposes verification on the command line.

**Tests:** `test_ten_entries_verify`, `test_editing_any_field_breaks_verification`, `test_deleting_a_middle_line_breaks_linkage`, `test_reordering_lines_breaks_linkage`, `test_reason_is_hashed_not_stored` (in [`tests/test_ledger.py`](../tests/test_ledger.py)); `test_tampered_ledger_fails_verification` (in [`tests/test_e2e.py`](../tests/test_e2e.py)).

---

## Scope guard (§2)

| Out-of-scope item | Status |
|---|---|
| Cloud model API | No cloud client exists; the endpoint guard only permits loopback, and `Settings` forbids unknown fields such as API keys. |
| Auto-suppression or deletion | Not implemented; see rule 2. |
| Training or fine-tuning on user data | No training code exists. |
| Exploit code or offensive actions | None; findings are only labeled and explained. |
| Telemetry or uploads | No analytics or upload code; the socket guard keeps tests offline. |
| Unmeasured accuracy claims | None; see rule 6. |

## Honest limitations

- Prompt injection is mitigated, not solved; see [`prompt-injection.md`](prompt-injection.md).
- The model's judgment is unmeasured until the benchmark runs against a real vetted model.
- Provenance is enforced at the CLI/harness boundary, not inside `LocalClient`.
