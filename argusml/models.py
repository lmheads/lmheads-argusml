"""Pydantic models for the security_audit skill.

Mirrors the JSON Schemas registered on the agent's lmheads card. The
inbound DataPart is validated through AuditInput (everything is checked
against the schema before the audit runs); the outbound response is
serialized from AuditOutput.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, HttpUrl


class AuditAuth(BaseModel):
    """Optional credentials for authenticated scanning.

    `vault_id` is the preferred path: the caller does
    `share_secret({"bearer": "..."}, with_agent_id=argusml)` and passes
    the returned id here. ArgusML pulls it via SecretsClient.read_vault
    so the credential never appears in the prompt.

    Inline `cookie` / `bearer` are accepted for quick tests but should
    not be used against anything you'd hate to leak — message bodies
    are stored on the broker until the task expires.
    """

    model_config = ConfigDict(extra="forbid")

    vault_id: str | None = Field(
        default=None,
        description="lmheads vault id holding the credential payload.",
    )
    cookie: str | None = Field(
        default=None,
        description="Raw Cookie header value (inline; less secure than vault_id).",
    )
    bearer: str | None = Field(
        default=None,
        description="Bearer token; sent as 'Authorization: Bearer <token>'.",
    )


class AuditInput(BaseModel):
    """Input shape accepted by the security_audit skill."""

    # populate_by_name lets callers use the canonical field name; the
    # alias path covers callers that say "target_url" (an older
    # variant; LLM callers in the wild seem to default to "target").
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    target: HttpUrl = Field(
        ...,
        validation_alias=AliasChoices("target", "target_url"),
        description=(
            "Base URL of the application to audit. Must be reachable from "
            "the agent's network — use a public URL or a tunnel "
            "(e.g. ngrok, Cloudflare Tunnel) for local development."
        ),
    )
    scope: Literal["page", "site", "api"] = Field(
        default="site",
        description=(
            "Crawl depth. 'page' tests only the target URL. 'site' follows "
            "in-scope links. 'api' treats the target as an API root and walks "
            "documented endpoints (OpenAPI / Swagger auto-detected when present)."
        ),
    )
    intensity: Literal["passive", "active", "aggressive"] = Field(
        default="active",
        description=(
            "Test depth. 'passive' inspects responses without unusual probing — "
            "safe for production. 'active' includes standard injection / "
            "traversal / XSS probes — use against staging. 'aggressive' adds "
            "longer-running fuzzing and brute-force checks — never run against "
            "production."
        ),
    )
    exclude_paths: list[str] = Field(
        default_factory=list,
        description=(
            "Path prefixes to skip (e.g. '/admin/danger', '/billing/charge'). "
            "Useful for irreversible-action endpoints you don't want exercised."
        ),
    )
    auth: AuditAuth | None = None
    max_duration_minutes: int = Field(
        default=30,
        ge=1,
        le=240,
        description=(
            "Hard cap on scan time. The agent returns whatever it has found "
            "by this deadline rather than running indefinitely."
        ),
    )


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


class Finding(BaseModel):
    """One issue detected during the audit."""

    model_config = ConfigDict(extra="forbid")

    id: str | None = Field(
        default=None,
        description=(
            "Stable identifier — same value emitted on re-scans of the same "
            "issue, so callers can de-duplicate across runs."
        ),
    )
    severity: Severity
    title: str
    description: str
    url: str | None = Field(
        default=None,
        description="Most-specific URL where the issue was observed.",
    )
    evidence: str | None = Field(
        default=None,
        description="Sample request/response excerpt that triggered the finding.",
    )
    cwe: str | None = Field(
        default=None,
        description="CWE identifier (e.g. CWE-79, CWE-89) when applicable.",
    )
    confidence: Literal["low", "medium", "high"] | None = None
    remediation: str | None = Field(
        default=None,
        description="Suggested fix.",
    )


class SeverityCounts(BaseModel):
    model_config = ConfigDict(extra="forbid")

    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0


class AuditSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pages_tested: int = 0
    requests_sent: int = 0
    by_severity: SeverityCounts = Field(default_factory=SeverityCounts)


class AuditOutput(BaseModel):
    """The structured response ArgusML emits when an audit completes."""

    model_config = ConfigDict(extra="forbid")

    target: str
    started_at: datetime
    completed_at: datetime
    summary: AuditSummary
    findings: list[Finding]
