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
from collections.abc import Awaitable, Callable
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


# Shape of one nuclei `-stats-json` line. All values arrive as strings
# (nuclei stringifies even numeric counters); consumers convert as
# needed. Keys observed: duration, errors, hosts, matched, percent,
# requests, rps, startedAt, templates, total.
ScannerStats = dict[str, str]
ProgressCallback = Callable[[ScannerStats], Awaitable[None]]


class ScannerNotFoundError(RuntimeError):
    """Raised when the scanner binary isn't on PATH.

    Surfaces as a `rejected` task state to the caller — we don't want to
    silently return zero findings when we couldn't actually scan.
    """


async def run_audit(
    input: AuditInput,
    *,
    on_progress: ProgressCallback | None = None,
) -> AuditOutput:
    """Run the audit and return the structured result.

    Always returns an AuditOutput, even when the scanner exits early
    or finds nothing — empty findings + zero counts is a valid scan
    result that callers know how to render.

    Logs cover the full subprocess lifecycle: command, pid, runtime,
    exit status (with a kill flag when we hit the wall-clock cap),
    output sizes, and parse yield. INFO is enough to follow what
    happened; DEBUG dumps the scanner's first 2k of stderr (template-
    loading noise) when something goes wrong.

    `on_progress` (when supplied) is invoked once per nuclei
    `-stats-json` line — roughly every 5s — with the parsed stats
    dict. The final stats line is also used to populate
    `summary.requests_sent` so callers can tell "0 findings out of N
    tests" apart from "scanner did nothing".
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

    # Read both pipes line-by-line so we can dispatch -stats-json lines
    # to on_progress as they arrive (proc.communicate() would block
    # until the scanner exits, defeating the point of progress).
    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    last_stats: ScannerStats | None = None

    async def _drain_stdout() -> None:
        assert proc.stdout is not None
        while True:
            line = await proc.stdout.readline()
            if not line:
                return
            stdout_chunks.append(line)

    async def _drain_stderr() -> None:
        nonlocal last_stats
        assert proc.stderr is not None
        while True:
            line = await proc.stderr.readline()
            if not line:
                return
            stderr_chunks.append(line)
            stats = _parse_stats_line(line)
            if stats is None:
                continue
            last_stats = stats
            if on_progress is not None:
                try:
                    await on_progress(stats)
                except Exception:  # noqa: BLE001 — callback errors must not abort the scan
                    log.exception("on_progress callback raised; ignoring")

    stdout_task = asyncio.create_task(_drain_stdout())
    stderr_task = asyncio.create_task(_drain_stderr())

    # Hard wall-clock cap. The scanner's own -timeout is per-template;
    # we wrap proc.wait() in asyncio.wait_for so a runaway crawl can't
    # blow past max_duration_minutes by exhausting templates.
    deadline_seconds = input.max_duration_minutes * 60
    killed = False
    try:
        await asyncio.wait_for(proc.wait(), timeout=deadline_seconds)
    except asyncio.TimeoutError:
        killed = True
        log.warning(
            "scanner pid=%s exceeded %ds; killing",
            proc.pid, deadline_seconds,
        )
        proc.kill()
        await proc.wait()

    # Drain the readers — they exit on EOF after the process dies.
    await asyncio.gather(stdout_task, stderr_task)

    stdout = b"".join(stdout_chunks)
    stderr = b"".join(stderr_chunks)

    duration = time.monotonic() - started_monotonic
    log.info(
        "scanner pid=%s exit=%s killed=%s duration=%.1fs "
        "stdout=%dB stderr=%dB",
        proc.pid, proc.returncode, killed, duration,
        len(stdout), len(stderr),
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
    summary = _summarize(findings)
    if last_stats is not None:
        # `requests` is the count of HTTP/network probes nuclei
        # actually issued — the right answer to "how many tests were
        # done?". `templates` would over-count (each template can
        # expand to many requests) and `total` is the planned target,
        # not what was issued before timeout.
        try:
            summary.requests_sent = int(last_stats.get("requests", 0))
        except (TypeError, ValueError):
            pass

    completed_at = datetime.now(timezone.utc)
    log.info(
        "audit done target=%s findings=%d requests=%d duration=%.1fs",
        input.target_url, len(findings), summary.requests_sent, duration,
    )

    return AuditOutput(
        target=str(input.target_url),
        started_at=started_at,
        completed_at=completed_at,
        summary=summary,
        findings=findings,
    )


def _parse_stats_line(line: bytes) -> ScannerStats | None:
    """Detect and parse one nuclei -stats-json line.

    nuclei emits a JSON object on stderr every -stats-interval seconds
    (default 5s) when -stats-json is set. We discriminate stats lines
    from other stderr noise by requiring the JSON to carry both
    `templates` and `requests` keys — both are present on every stats
    tick and aren't shared by anything else nuclei writes to stderr.
    """
    s = line.decode("utf-8", errors="replace").strip()
    if not (s.startswith("{") and s.endswith("}")):
        return None
    try:
        obj = json.loads(s)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None
    if "templates" not in obj or "requests" not in obj:
        return None
    return obj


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
        "-stats-json",       # one JSON stats line on stderr every 5s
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
