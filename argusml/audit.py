"""Run a security audit by invoking the bundled scanner subprocess.

The scanner of choice is nuclei (ProjectDiscovery) — single Go binary,
JSONL output that maps cleanly to our Finding shape, fast enough that a
30-minute scan easily covers 1000+ checks against a typical web app.
The Dockerfile installs it pre-built so this module can shell out
without any vendor-specific setup.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import time
from datetime import datetime, timezone

from .findings import map_nuclei_event
from .models import (
    AuditInput,
    AuditOutput,
    AuditSummary,
    Finding,
    Severity,
    SeverityCounts,
)

log = logging.getLogger("argusml.audit")


SCANNER_BIN = os.environ.get("ARGUSML_SCANNER_BIN", "nuclei")


class ScannerNotFoundError(RuntimeError):
    """Raised when the scanner binary isn't on PATH.

    Surfaces as a `rejected` task state to the caller — we don't want to
    silently return zero findings when we couldn't actually scan.
    """


async def run_audit(input: AuditInput) -> AuditOutput:
    """Run the audit and return the structured result.

    Always returns an AuditOutput, even when the scanner exits early
    or finds nothing — empty findings + zero counts is a valid scan
    result that callers know how to render.

    Logs cover the full subprocess lifecycle: command, pid, runtime,
    exit status (with a kill flag when we hit the wall-clock cap),
    output sizes, and parse yield. INFO is enough to follow what
    happened; DEBUG dumps the scanner's first 2k of stderr (template-
    loading noise) when something goes wrong.
    """
    if shutil.which(SCANNER_BIN) is None:
        raise ScannerNotFoundError(
            f"scanner binary '{SCANNER_BIN}' not found on PATH"
        )

    started_at = datetime.now(timezone.utc)
    started_monotonic = time.monotonic()

    cmd = _build_command(input)
    log.info(
        "scanner starting target=%s scope=%s intensity=%s "
        "deadline=%ds argv_len=%d",
        input.target_url, input.scope, input.intensity,
        input.max_duration_minutes * 60, len(cmd),
    )
    log.debug("scanner argv: %s", " ".join(cmd))

    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    log.info("scanner pid=%s spawned", proc.pid)

    # Hard wall-clock cap. The scanner's own -timeout is per-template;
    # we wrap the whole process in asyncio.wait_for so a runaway crawl
    # can't blow past max_duration_minutes by exhausting templates.
    deadline_seconds = input.max_duration_minutes * 60
    killed = False
    try:
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(), timeout=deadline_seconds
        )
    except asyncio.TimeoutError:
        killed = True
        log.warning(
            "scanner pid=%s exceeded %ds; killing",
            proc.pid, deadline_seconds,
        )
        proc.kill()
        stdout, stderr = await proc.communicate()

    duration = time.monotonic() - started_monotonic
    log.info(
        "scanner pid=%s exit=%s killed=%s duration=%.1fs "
        "stdout=%dB stderr=%dB",
        proc.pid, proc.returncode, killed, duration,
        len(stdout) if stdout else 0,
        len(stderr) if stderr else 0,
    )
    if stderr:
        # Scanner stderr is verbose noise about template loading; only
        # surface at debug. Real failures usually exit non-zero AND log.
        log.debug(
            "scanner pid=%s stderr (first 2k):\n%s",
            proc.pid,
            stderr.decode("utf-8", errors="replace")[:2000],
        )

    findings = _parse_jsonl(stdout)

    completed_at = datetime.now(timezone.utc)
    log.info(
        "audit done target=%s findings=%d duration=%.1fs",
        input.target_url, len(findings), duration,
    )

    return AuditOutput(
        target=str(input.target_url),
        started_at=started_at,
        completed_at=completed_at,
        summary=_summarize(findings),
        findings=findings,
    )


def _build_command(input: AuditInput) -> list[str]:
    """Translate AuditInput → scanner CLI args.

    Args correspond to nuclei flags. Kept narrow on purpose; we
    deliberately don't expose every nuclei knob through the skill —
    most of them are operationally dangerous (rate limiting, custom
    template paths) or outside the demo's scope.
    """
    cmd: list[str] = [
        SCANNER_BIN,
        "-target", str(input.target_url),
        "-jsonl",            # JSONL findings to stdout
        "-silent",           # no progress noise
        "-no-color",
        "-disable-update-check",
    ]

    # Intensity → severity bands. The scanner ships templates tagged
    # by category; we filter to the safe / standard / aggressive set
    # so 'passive' is genuinely safe and 'aggressive' is opt-in.
    if input.intensity == "passive":
        # Read-only checks: tech detection, exposed-files, known
        # information disclosures.
        cmd += ["-tags", "tech,exposure,osint", "-severity", "info,low,medium"]
    elif input.intensity == "active":
        cmd += ["-severity", "low,medium,high,critical"]
    else:  # aggressive
        cmd += [
            "-severity", "info,low,medium,high,critical",
            "-rate-limit", "150",
        ]

    # Scope → crawl flags.
    if input.scope == "page":
        # Single URL only — disable any auto-following.
        pass
    elif input.scope == "site":
        # Walk in-scope links discovered via same-host pages.
        cmd += ["-include-tags", "fuzzing"]
    elif input.scope == "api":
        # API-shaped target. Headless follow-up disabled; let the
        # nuclei OpenAPI/Swagger templates do the discovery.
        cmd += ["-tags", "swagger,openapi,api"]

    # Exclude paths — translated to nuclei's -exclude-id format only
    # works on template ids, not URLs. For URL exclusion we'd need a
    # config file; for the demo, leave as a TODO and ignore here.
    if input.exclude_paths:
        log.warning(
            "exclude_paths not yet wired to scanner CLI; ignoring %r",
            input.exclude_paths,
        )

    # Auth → custom headers. Vault resolution is the executor's job;
    # by the time we get here the bearer/cookie are inline strings.
    if input.auth:
        if input.auth.bearer:
            cmd += ["-H", f"Authorization: Bearer {input.auth.bearer}"]
        if input.auth.cookie:
            cmd += ["-H", f"Cookie: {input.auth.cookie}"]

    return cmd


def _parse_jsonl(stdout: bytes) -> list[Finding]:
    findings: list[Finding] = []
    seen = 0
    parse_errors = 0
    mapper_drops = 0
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        seen += 1
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            parse_errors += 1
            log.debug("non-JSON scanner output ignored: %s", line[:200])
            continue
        finding = map_nuclei_event(event)
        if finding is None:
            mapper_drops += 1
            continue
        findings.append(finding)
    if seen and (parse_errors or mapper_drops):
        # Counts only logged when something was dropped — a clean
        # scan stays quiet at INFO. Useful when the caller asks
        # "why did the scan return zero findings?"
        log.info(
            "parsed %d/%d scanner events (parse_errors=%d mapper_drops=%d)",
            len(findings), seen, parse_errors, mapper_drops,
        )
    return findings


def _summarize(findings: list[Finding]) -> AuditSummary:
    counts = SeverityCounts()
    for f in findings:
        # f.severity is a Severity Enum; pull the string value for the
        # field name so the dict access stays readable.
        attr = f.severity.value
        setattr(counts, attr, getattr(counts, attr) + 1)
    # pages_tested / requests_sent aren't surfaced by nuclei's JSONL;
    # leave at 0 for now. A future enhancement is to pass `-stats-json`
    # and merge the run summary in.
    return AuditSummary(by_severity=counts)


__all__ = ["run_audit", "ScannerNotFoundError"]
