"""Map nuclei JSONL output → ArgusML's Finding shape.

Nuclei's JSONL one-line-per-event format is the easiest stable
integration surface for a third party. We don't claim 100 % coverage
of every field nuclei emits — just the ones that map cleanly to our
caller-facing schema.

Reference: https://docs.projectdiscovery.io/tools/nuclei/running#json-output
"""

from __future__ import annotations

from typing import Any

from .models import Finding, Severity


# nuclei's severity values map to ours 1:1 in the common case. Anything
# unrecognized (e.g. "unknown") falls through to "info" rather than
# silently dropping the finding.
_SEVERITY_MAP: dict[str, Severity] = {
    "critical": Severity.critical,
    "high":     Severity.high,
    "medium":   Severity.medium,
    "low":      Severity.low,
    "info":     Severity.info,
    "informational": Severity.info,
    "unknown":  Severity.info,
}


def map_nuclei_event(event: dict[str, Any]) -> Finding | None:
    """Convert a single nuclei JSONL row to a Finding.

    Returns None when the event is missing the bare-minimum fields
    we need (severity + title + description). Some nuclei rows are
    diagnostic-only — those should be filtered, not surfaced.
    """
    info = event.get("info") or {}
    if not info:
        return None

    severity_raw = (info.get("severity") or "").lower()
    severity = _SEVERITY_MAP.get(severity_raw)
    if severity is None:
        return None

    title = info.get("name") or event.get("template-id") or ""
    description = info.get("description") or ""
    if not title or not description:
        return None

    classification = info.get("classification") or {}
    cwe_list = classification.get("cwe-id") or []
    cwe = None
    if isinstance(cwe_list, list) and cwe_list:
        # nuclei emits "cwe-79" lowercase; normalize to upper-case.
        cwe = str(cwe_list[0]).upper()

    return Finding(
        # template-id + matched-at give a stable per-issue identity.
        # Two scans of the same target should produce the same id for
        # the same finding, even when nuclei changes its run-id.
        id=_stable_id(event),
        severity=severity,
        title=title,
        description=description,
        url=event.get("matched-at") or event.get("host"),
        evidence=_evidence(event),
        cwe=cwe,
        confidence=_confidence(info),
        remediation=info.get("remediation"),
    )


def _stable_id(event: dict[str, Any]) -> str:
    template = event.get("template-id") or "unknown-template"
    where = event.get("matched-at") or event.get("host") or ""
    return f"{template}:{where}"


def _evidence(event: dict[str, Any]) -> str | None:
    """Build a compact evidence excerpt from the request/response.

    Nuclei's full request/response can be thousands of bytes; truncate
    aggressively — the caller wants enough to file a ticket, not a
    pcap dump. Falls back to extracted-results when the raw bodies
    aren't present.
    """
    parts: list[str] = []
    if req := event.get("request"):
        parts.append(f"Request:\n{_truncate(str(req), 400)}")
    if resp := event.get("response"):
        parts.append(f"Response:\n{_truncate(str(resp), 400)}")
    if not parts:
        extracted = event.get("extracted-results")
        if extracted:
            parts.append(f"Extracted: {_truncate(str(extracted), 200)}")
    return "\n\n".join(parts) or None


def _truncate(text: str, max_len: int) -> str:
    if len(text) <= max_len:
        return text
    return text[: max_len - 1] + "…"


def _confidence(info: dict[str, Any]) -> str | None:
    """Coerce nuclei's tags into our confidence enum.

    Nuclei doesn't ship a first-class confidence field; tags like
    'osint', 'tech', 'fingerprint' tend to be informational with low
    actionable confidence. Templates explicitly tagged 'cve' map to
    high. Everything else is medium.
    """
    tags = info.get("tags") or []
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.split(",")]
    tagset = {t.lower() for t in tags}
    if "cve" in tagset:
        return "high"
    if {"osint", "tech", "fingerprint", "exposure"} & tagset:
        return "low"
    return "medium"
