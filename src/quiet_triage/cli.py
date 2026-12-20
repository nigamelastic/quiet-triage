"""Command-line interface for quiet-triage.

Exit codes:
    0  success (including findings that degraded to needs_human)
    1  input or output error (unreadable or invalid findings, unwritable report)
    2  configuration, endpoint, or provenance error
    3  ledger error (write failure or failed verification)
"""

from __future__ import annotations

import importlib.util
import json
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, cast

import typer
from pydantic import ValidationError
from typer.core import TyperGroup

from . import __version__
from .config import Settings, UnsafeEndpoint
from .decide import TriagedFinding, apply_triage
from .inference import LocalClient
from .inputs import InputError, load_document
from .ledger import LedgerError, utc_timestamp, verify
from .prompts import render_prompt
from .provenance import Manifest, ProvenanceError, list_manifests, load_manifest
from .schemas import TriageResponse

EXIT_OK = 0
EXIT_INPUT = 1
EXIT_CONFIG = 2
EXIT_LEDGER = 3


_EXAMPLES = (
    "Examples:\n"
    "  quiet-triage findings.json --out triaged.json "
    "--ledger decisions.jsonl --manifest manifests/example.json\n"
    "  quiet-triage findings.sarif --format markdown --out triaged.md "
    "--ledger decisions.jsonl --manifest manifests/example.json\n"
    "  quiet-triage verify-ledger decisions.jsonl\n"
    "  quiet-triage models list\n"
    "  quiet-triage bench --report bench/results.md --mock"
)


class _DefaultCommandGroup(TyperGroup):
    """Dispatch to the ``triage`` command when no subcommand is given.

    This keeps ``quiet-triage INPUT --out ...`` working while still allowing
    ``verify-ledger``, ``models``, and ``bench`` subcommands.
    """

    default_command = "triage"

    def parse_args(self, ctx: typer.Context, args: list[str]) -> list[str]:  # type: ignore[override]
        if args and args[0] not in {*self.commands, "--help", "-h"}:
            args = [self.default_command, *args]
        return super().parse_args(ctx, args)


app = typer.Typer(
    help=(
        "Local-first security finding triage. Inference is restricted to loopback "
        "endpoints, and nothing is ever sent off the machine. Findings are never "
        "deleted or hidden: likely false positives are only re-ranked and annotated."
    ),
    no_args_is_help=True,
    add_completion=False,
    cls=_DefaultCommandGroup,
    epilog=_EXAMPLES,
)

models_app = typer.Typer(help="Inspect model provenance manifests.")
app.add_typer(models_app, name="models")


class OutputFormat(StrEnum):
    """Report formats."""

    JSON = "json"
    MARKDOWN = "markdown"
    SARIF = "sarif"


class CliConfigError(ValueError):
    """Raised for an unreadable or invalid ``--config`` file."""


def _load_settings(config: Path | None) -> Settings:
    if config is None:
        return Settings()
    try:
        data = json.loads(config.read_text(encoding="utf-8-sig"))
    except OSError as exc:
        raise CliConfigError(f"cannot read config {config}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise CliConfigError(f"{config} is not valid JSON: {exc.msg}") from exc
    if not isinstance(data, dict):
        raise CliConfigError(f"{config}: config must be a JSON object")
    try:
        return Settings.model_validate(data)
    except ValidationError as exc:
        raise CliConfigError(f"{config}: invalid settings: {exc}") from exc


def _render_json(
    triaged: list[TriagedFinding],
    *,
    model_id: str,
    manifest: Manifest,
    generated_at: str,
    input_schema_version: str | None,
) -> str:
    payload = {
        "schema_version": "1.0",
        "input_schema_version": input_schema_version,
        "generated_at": generated_at,
        "model": model_id,
        "manifest_sha256": manifest.file_sha256,
        "findings": [finding.model_dump(mode="json") for finding in triaged],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def _render_markdown(
    triaged: list[TriagedFinding],
    *,
    model_id: str,
    manifest: Manifest,
    generated_at: str,
) -> str:
    def _cell(text: str) -> str:
        return text.replace("|", "\\|").replace("\n", " ")

    lines = [
        "# quiet-triage report",
        "",
        f"- Model: `{model_id}`",
        f"- Manifest SHA-256: `{manifest.file_sha256 or 'not recorded'}`",
        f"- Generated: {generated_at}",
        f"- Findings: {len(triaged)} (none removed)",
        "",
        "| Rank | Label | Confidence | Finding | Reason |",
        "| --- | --- | --- | --- | --- |",
    ]
    for finding in triaged:
        triage = finding.triage
        notice = f" {triage.notice}" if triage.notice else ""
        lines.append(
            f"| {triage.rank} | {triage.label.value} | {triage.confidence:.2f} "
            f"| {_cell(finding.title)} | {_cell(triage.reason)}{notice} |"
        )
    return "\n".join(lines) + "\n"


_SARIF_LEVEL = {
    "real_issue": "error",
    "needs_human": "warning",
    "likely_false_positive": "note",
}


def _render_sarif(
    triaged: list[TriagedFinding],
    *,
    model_id: str,
    manifest: Manifest,
    generated_at: str,
) -> str:
    results = []
    for finding in triaged:
        triage = finding.triage
        result: dict[str, Any] = {
            "ruleId": finding.tool_finding_id or triage.label.value,
            "level": _SARIF_LEVEL[triage.label.value],
            "message": {
                "text": (
                    f"{triage.reason} (label: {triage.label.value}, "
                    f"confidence: {triage.confidence:.2f})"
                )
            },
            "properties": {
                "finding_id": finding.id,
                "label": triage.label.value,
                "confidence": triage.confidence,
                "rank": triage.rank,
                "notice": triage.notice,
            },
        }
        if finding.target:
            result["locations"] = [
                {"physicalLocation": {"artifactLocation": {"uri": finding.target}}}
            ]
        results.append(result)

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "quiet-triage",
                        "version": __version__,
                        "informationUri": "https://github.com/nigamelastic/quiet-triage",
                    }
                },
                "invocations": [{"executionSuccessful": True}],
                "results": results,
                "properties": {
                    "model": model_id,
                    "manifest_sha256": manifest.file_sha256,
                    "generated_at": generated_at,
                },
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def _run_triage(
    input_path: Path,
    out: Path,
    ledger: Path,
    output_format: OutputFormat,
    config: Path | None,
    manifest_path: Path,
) -> None:
    settings = _load_settings(config)
    manifest = load_manifest(manifest_path)
    document = load_document(input_path)
    model_id = f"{manifest.model_name}@{manifest.version}"

    client = LocalClient(
        endpoint=settings.endpoint,
        model=manifest.model_name,
        timeout=settings.timeout,
    )
    responses: list[TriageResponse] = []
    for finding in document.findings:
        rendered = render_prompt(finding, settings)
        outcome = client.triage(rendered.user, system=rendered.system)
        if outcome.error is not None:
            typer.echo(f"warning: {outcome.error}", err=True)
        responses.append(outcome.response)

    moment = datetime.now(UTC)
    triaged = apply_triage(
        document.findings,
        responses,
        settings,
        model=model_id,
        manifest_sha256=manifest.file_sha256,
        ledger_path=ledger,
        now=moment,
    )
    generated_at = utc_timestamp(moment)

    if output_format is OutputFormat.JSON:
        text = _render_json(
            triaged,
            model_id=model_id,
            manifest=manifest,
            generated_at=generated_at,
            input_schema_version=document.schema_version,
        )
    elif output_format is OutputFormat.MARKDOWN:
        text = _render_markdown(
            triaged, model_id=model_id, manifest=manifest, generated_at=generated_at
        )
    else:
        text = _render_sarif(
            triaged, model_id=model_id, manifest=manifest, generated_at=generated_at
        )

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    typer.echo(f"wrote {out} ({len(triaged)} findings ranked, ledger {ledger})")


@app.command("triage")
def triage(
    input: Annotated[
        Path,
        typer.Argument(help="Findings file: triage-bridge Finding JSON or SARIF 2.1.0."),
    ],
    out: Annotated[Path, typer.Option("--out", "-o", help="Where to write the triage report.")],
    ledger: Annotated[Path, typer.Option("--ledger", help="Append every decision to this ledger.")],
    manifest: Annotated[
        Path,
        typer.Option("--manifest", help="Provenance manifest for the model (required)."),
    ],
    output_format: Annotated[
        OutputFormat, typer.Option("--format", help="Report format.")
    ] = OutputFormat.JSON,
    config: Annotated[
        Path | None, typer.Option("--config", help="JSON file of Settings overrides.")
    ] = None,
) -> None:
    """Triage FINDINGS and write a ranked report plus a tamper-evident ledger.

    Examples:

        quiet-triage findings.json --out triaged.json \
            --ledger decisions.jsonl --manifest manifests/example.json

        quiet-triage findings.sarif --format markdown --out triaged.md \
            --ledger decisions.jsonl --manifest manifests/example.json

        quiet-triage verify-ledger decisions.jsonl

        quiet-triage models list

        quiet-triage bench --report bench/results.md --mock
    """
    try:
        _run_triage(input, out, ledger, output_format, config, manifest)
    except InputError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INPUT) from exc
    except (UnsafeEndpoint, ProvenanceError, CliConfigError, ValidationError) as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=EXIT_CONFIG) from exc
    except LedgerError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=EXIT_LEDGER) from exc
    except OSError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INPUT) from exc


@app.command("verify-ledger")
def verify_ledger(
    ledger: Annotated[Path, typer.Argument(help="Ledger file to verify.")],
) -> None:
    """Verify the hash chain of a decision ledger."""
    try:
        count = verify(ledger)
    except LedgerError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=EXIT_LEDGER) from exc
    typer.echo(f"OK: {count} entries verified")


@models_app.command("list")
def models_list(
    directory: Annotated[
        Path, typer.Option("--dir", help="Directory of provenance manifests.")
    ] = Path("manifests"),
) -> None:
    """List models that have a valid provenance manifest."""
    try:
        manifests = list_manifests(directory)
    except ProvenanceError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=EXIT_CONFIG) from exc
    if not manifests:
        typer.echo(f"no valid manifests in {directory}")
        return
    for manifest in manifests:
        typer.echo(
            f"{manifest.model_name}@{manifest.version} "
            f"license={manifest.license} vetted_on={manifest.vetted_on}"
        )


def _find_bench_script() -> Path | None:
    """Locate ``bench/eval.py`` in this checkout (a console script has no repo on sys.path)."""
    for candidate in (Path.cwd(), *Path.cwd().parents):
        script = candidate / "bench" / "eval.py"
        if script.is_file():
            return script
    return None


def _load_bench_main() -> Callable[[list[str]], int] | None:
    script = _find_bench_script()
    if script is None:
        return None
    spec = importlib.util.spec_from_file_location("quiet_triage_bench_eval", script)
    if spec is None or spec.loader is None:
        return None
    module = importlib.util.module_from_spec(spec)
    # Register before executing so pydantic can resolve forward references.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return cast("Callable[[list[str]], int]", module.main)


@app.command("bench")
def bench_command(
    report: Annotated[
        Path, typer.Option("--report", help="Where to write the benchmark report.")
    ] = Path("bench/results.md"),
    mock: Annotated[
        bool, typer.Option("--mock", help="Use the deterministic mock predictor.")
    ] = False,
    model: Annotated[
        str | None, typer.Option("--model", help="Model name served by the local endpoint.")
    ] = None,
    manifest: Annotated[
        Path | None, typer.Option("--manifest", help="Provenance manifest for the model.")
    ] = None,
) -> None:
    """Run the benchmark harness from a source checkout and write its report."""
    bench_main = _load_bench_main()
    if bench_main is None:
        typer.echo(
            "error: the benchmark harness is only available from a source checkout",
            err=True,
        )
        raise typer.Exit(code=EXIT_CONFIG)

    arguments = ["--out", str(report)]
    if mock:
        arguments.append("--mock")
    if model is not None:
        arguments.extend(["--model", model])
    if manifest is not None:
        arguments.extend(["--manifest", str(manifest)])
    raise typer.Exit(code=bench_main(arguments))


if __name__ == "__main__":
    app()
