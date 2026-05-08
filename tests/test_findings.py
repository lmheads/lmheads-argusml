"""Round-trip nuclei JSONL fixture → Finding model.

Mocked at the parser layer so the test doesn't need the scanner
binary. The fixtures here are the actual JSONL shape nuclei emits
(captured from a real run, trimmed for brevity).
"""

from __future__ import annotations

import json

import pytest

from argusml.findings import map_nuclei_event
from argusml.models import Severity


# Realistic-shaped fixture — mirrors a CVE template hit. Fields outside
# what we read are kept on purpose so the parser ignores them gracefully.
CVE_HIT = {
    "template-id": "CVE-2021-44228",
    "info": {
        "name": "Apache Log4j2 RCE",
        "description": "Remote Code Execution via crafted JNDI lookup.",
        "severity": "critical",
        "tags": ["cve", "rce", "log4j"],
        "classification": {"cwe-id": ["cwe-77"]},
        "remediation": "Upgrade to Log4j 2.17.1 or later.",
    },
    "host": "https://example.com",
    "matched-at": "https://example.com/api/v1/login",
    "request": "POST /api/v1/login HTTP/1.1\r\nHost: example.com\r\n\r\n${jndi:ldap://x.example/a}",
    "response": "HTTP/1.1 500\r\n",
}

INFO_HIT = {
    "template-id": "tech-detect:nginx",
    "info": {
        "name": "Detected nginx",
        "description": "Web server identified as nginx.",
        "severity": "info",
        "tags": ["tech", "fingerprint"],
    },
    "host": "https://example.com",
    "matched-at": "https://example.com",
}

MISSING_INFO = {"template-id": "broken", "info": None}


def test_maps_cve_with_high_confidence_and_normalized_cwe():
    f = map_nuclei_event(CVE_HIT)
    assert f is not None
    assert f.severity is Severity.critical
    assert f.title == "Apache Log4j2 RCE"
    assert "${jndi:" in (f.evidence or "")
    assert f.cwe == "CWE-77"
    assert f.confidence == "high"
    assert f.remediation is not None
    # ID is stable across runs of the same template against the same URL.
    assert f.id == "CVE-2021-44228:https://example.com/api/v1/login"


def test_maps_info_finding_with_low_confidence():
    f = map_nuclei_event(INFO_HIT)
    assert f is not None
    assert f.severity is Severity.info
    assert f.confidence == "low"
    assert f.cwe is None


def test_skips_events_without_info_block():
    assert map_nuclei_event(MISSING_INFO) is None


def test_skips_events_with_unknown_severity():
    bad = json.loads(json.dumps(CVE_HIT))
    bad["info"]["severity"] = "🦞"
    assert map_nuclei_event(bad) is None


def test_falls_back_to_template_id_when_name_missing():
    """nuclei templates sometimes ship with an empty name and only an
    id like 'cve-2021-44228' — surface those as a finding rather than
    silently dropping. The test pins the fallback behavior."""
    no_name = json.loads(json.dumps(CVE_HIT))
    no_name["info"]["name"] = ""
    f = map_nuclei_event(no_name)
    assert f is not None
    assert f.title == "CVE-2021-44228"


def test_skips_events_missing_both_title_and_description():
    bad = json.loads(json.dumps(CVE_HIT))
    bad["info"]["name"] = ""
    bad["template-id"] = ""
    bad["info"]["description"] = ""
    assert map_nuclei_event(bad) is None
