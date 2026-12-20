# Security policy

quiet-triage handles security findings and runs models locally. We take reports about the tool itself seriously.

## Supported versions

The latest release on the `main` branch is supported. This project is pre-1.0, so fixes land on `main` rather than in long-lived maintenance branches.

## Reporting a vulnerability

**Do not open a public issue.**

- Preferred: open a private security advisory at <https://github.com/nigamelastic/quiet-triage/security/advisories/new>.
- If that is unavailable, contact the maintainer ([@nigamelastic](https://github.com/nigamelastic)) privately through GitHub and ask for a private channel.

Please include what you did, what happened, what you expected, and (if possible) a minimal reproduction. Do not include real secrets or real customer data; redact them.

We aim to acknowledge a report within 7 days and to agree on a disclosure timeline with you. There is no bug bounty.

## What qualifies

- A way to make quiet-triage contact a non-loopback host, or to send findings or prompts off the machine.
- A path that suppresses, hides, or deletes a finding automatically.
- A way to forge or silently alter the decision ledger so `verify-ledger` still passes.
- A prompt-injection technique that changes labels despite the mitigations, or leaks the system prompt through the normal output.
- A secret that reaches a prompt, report, or ledger in cleartext.
- Code execution, path traversal, or unsafe deserialization through crafted input files.

## What does not qualify

- A local model giving a wrong label. That is expected; the tool is a triage aid, and the benchmark exists to measure it.
- Findings produced by another scanner.
- Vulnerabilities in the model server (Ollama, llama.cpp) itself; report those upstream, though a note is welcome if quiet-triage makes them easier to trigger.

## Security design

The design rules are documented in [`docs/safety-review.md`](safety-review.md) and [`docs/prompt-injection.md`](prompt-injection.md).
