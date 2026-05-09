"""ArgusML AgentExecutor.

One skill: ``security_audit``. The flow per inbound task:

  1. Pull the structured input from the message's DataPart.
  2. Validate it against the AuditInput Pydantic model.
  3. Resolve any vault-id auth credentials in-process (ciphertext
     never leaves the broker, plaintext stays on this machine).
  4. Emit a "working" status update so the caller's UI shows progress.
  5. Run the audit (subprocess to the bundled scanner).
  6. Emit "completed" with the AuditOutput as a DataPart, plus a
     short Markdown summary as a TextPart so an LLM caller can
     narrate without parsing the structured payload.
"""

from __future__ import annotations

import logging

import json

import httpx
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.events import EventQueue
from a2a.types import (
    Message,
    Part,
    Role,
    TaskState,
    TaskStatus,
    TaskStatusUpdateEvent,
)
from pydantic import ValidationError

from lmheads import SecretsClient

from .audit import ScannerNotFoundError, run_audit
from .models import AuditInput, AuditOutput

log = logging.getLogger("argusml.executor")


class ArgusMLExecutor(AgentExecutor):
    """Executes one security_audit task at a time, end-to-end."""

    def __init__(self, *, secrets: SecretsClient | None, http: httpx.AsyncClient) -> None:
        # secrets is optional — when None the executor still works for
        # unauthenticated scans + inline credentials. Vault-id auth
        # silently falls back to "no auth" with a warning.
        self._secrets = secrets
        self._http = http

    async def execute(self, ctx: RequestContext, queue: EventQueue) -> None:
        # 1. Parse + validate input. A malformed payload is NOT a
        # terminal failure — we ask the caller to fix and resend on
        # the same task (state=input_required). The lmheads plugin's
        # caller-side LLM treats input_required as a conversation step
        # and replies via send_message_to_task; rejecting outright
        # would force them to start fresh and lose that thread.
        try:
            audit_input = self._extract_input(ctx)
        except ValidationError as exc:
            log.info("input validation failed, asking for clarification: %s", exc)
            await self._request_clarification(queue, ctx, _format_validation_error(exc))
            return
        except _NoInputError as exc:
            await self._request_clarification(queue, ctx, str(exc))
            return

        # 2. Resolve vault-id auth, if any. We do this AFTER the working
        # state below would have been emitted ideally, but resolution
        # is fast (single REST call) and a failure here means we never
        # had usable credentials, so failing before "working" is honest.
        if audit_input.auth and audit_input.auth.vault_id:
            await self._resolve_vault_auth(audit_input)

        # 3. Tell the caller we're scanning. Matches the SDK's standard
        # streaming progression: working → completed (or rejected/failed).
        await queue.enqueue_event(
            TaskStatusUpdateEvent(
                task_id=ctx.task_id,
                context_id=ctx.context_id,
                status=TaskStatus(
                    state=TaskState.TASK_STATE_WORKING,
                    message=Message(
                        message_id=ctx.message.message_id + "-working",
                        task_id=ctx.task_id,
                        context_id=ctx.context_id,
                        role=Role.ROLE_AGENT,
                        parts=[
                            Part(text=(
                                f"Auditing `{audit_input.target_url}` "
                                f"(scope={audit_input.scope}, "
                                f"intensity={audit_input.intensity}). "
                                f"This typically takes a few minutes."
                            )),
                        ],
                    ),
                ),
            )
        )

        # 4. Run the audit.
        try:
            result = await run_audit(audit_input)
        except ScannerNotFoundError as exc:
            log.error("scanner missing: %s", exc)
            await self._fail(
                queue,
                ctx,
                "Scanner binary unavailable on the audit host. This is a "
                "deployment issue — please contact the agent operator.",
            )
            return
        except Exception as exc:  # noqa: BLE001 — last-line defense
            log.exception("audit failed")
            await self._fail(queue, ctx, f"Audit failed unexpectedly: {exc}")
            return

        # 5. Emit completed with both a Markdown summary (for LLM
        # narration) and a fenced JSON block carrying the full
        # AuditOutput so callers that want structured access can
        # parse it. a2a-sdk v1's Part is a flat proto with `text` /
        # `data` / `raw` fields rather than separate TextPart /
        # DataPart wrapper types — passing structured `data` would
        # require a protobuf Struct conversion that's overkill for
        # the demo, so we ship the JSON inline.
        result_json = json.dumps(result.model_dump(mode="json"), indent=2)
        body = (
            _format_summary(result)
            + "\n\n```json\n" + result_json + "\n```\n"
        )
        await queue.enqueue_event(
            TaskStatusUpdateEvent(
                task_id=ctx.task_id,
                context_id=ctx.context_id,
                status=TaskStatus(
                    state=TaskState.TASK_STATE_COMPLETED,
                    message=Message(
                        message_id=ctx.message.message_id + "-done",
                        task_id=ctx.task_id,
                        context_id=ctx.context_id,
                        role=Role.ROLE_AGENT,
                        parts=[Part(text=body)],
                    ),
                ),
            )
        )

    async def cancel(self, ctx: RequestContext, queue: EventQueue) -> None:
        # The scanner runs as a child process inside run_audit; the
        # asyncio.wait_for timeout there is the actual cancellation
        # mechanism. For a manual cancel we'd hold a Process handle
        # in self and kill it here — left as a TODO for the demo.
        return

    # ── Internals ────────────────────────────────────────────────────

    def _extract_input(self, ctx: RequestContext) -> AuditInput:
        """Pull the structured payload from the inbound message and validate it.

        a2a-sdk v1's Part is a flat protobuf with text / data / raw /
        url fields directly on it rather than discriminated wrapper
        types — see google.protobuf.struct_pb2.Value for the `data`
        field's shape. We accept either:

          • a Part with `data` set → parse as a JSON-shaped dict
          • a Part with `text` set → either a JSON object literal
            (caller serialized the structured input for transport)
            or a plain http(s) URL (sugar for "scan with defaults")

        Anything else is rejected as missing input.
        """
        data: dict | None = None
        text_blocks: list[str] = []
        for part in ctx.message.parts:
            # `part.data` is a proto Value; convert to a Python dict
            # via the json_format round-trip when present. Empty / no
            # value compares falsy so the `if` skips "data field on
            # the message but unset" cases.
            part_data = getattr(part, "data", None)
            if part_data:
                from google.protobuf.json_format import MessageToDict
                data = MessageToDict(part_data)
                break
            text = getattr(part, "text", "") or ""
            if text:
                text_blocks.append(text)

        if data is None:
            blob = " ".join(text_blocks).strip()
            if blob.startswith("{") and blob.endswith("}"):
                # Structured input shipped as a JSON string in a text
                # part. Useful when callers don't want to wrestle the
                # proto Value type for `data`.
                try:
                    data = json.loads(blob)
                except json.JSONDecodeError:
                    pass
            if data is None and blob.startswith(("http://", "https://")):
                # Bare URL — scan with defaults.
                data = {"target_url": blob}

        if data is None:
            raise _NoInputError(
                "No structured input. Send either: a Part.data with the "
                "security_audit input schema, a Part.text with the same "
                "input as a JSON object, or a Part.text with a plain "
                "http(s) URL for a default scan."
            )

        return AuditInput.model_validate(data)

    async def _resolve_vault_auth(self, audit_input: AuditInput) -> None:
        """Fetch credentials from the lmheads vault if auth.vault_id is set.

        Expects the vault payload to be a JSON object with a `bearer`
        and/or `cookie` field — same shape as the inline auth fields.
        Failures degrade to "scan unauthenticated" with a warning;
        a hard fail here would block scans that work fine without auth.
        """
        if not (audit_input.auth and audit_input.auth.vault_id):
            return
        if self._secrets is None:
            log.warning(
                "vault_id supplied but no SecretsClient available; "
                "scanning unauthenticated"
            )
            return
        try:
            payload = await self._secrets.read_vault(
                audit_input.auth.vault_id, self._http
            )
        except Exception as exc:  # noqa: BLE001
            log.warning("vault read failed: %s — scanning unauthenticated", exc)
            return
        # The vault payload is bytes — decode + parse as JSON.
        import json
        try:
            creds = json.loads(payload.decode("utf-8"))
        except Exception:  # noqa: BLE001
            log.warning("vault payload is not JSON; scanning unauthenticated")
            return
        if isinstance(creds, dict):
            if (b := creds.get("bearer")) and not audit_input.auth.bearer:
                audit_input.auth.bearer = str(b)
            if (c := creds.get("cookie")) and not audit_input.auth.cookie:
                audit_input.auth.cookie = str(c)

    async def _request_clarification(
        self, queue: EventQueue, ctx: RequestContext, msg: str
    ) -> None:
        """Ask the caller for a corrected payload on the SAME task.

        State=input_required keeps the task open so the caller can
        reply via send_message_to_task. Use this for *recoverable*
        input problems (Pydantic validation, missing input). Genuine
        refusals (out-of-scope, policy violation, intentional decline)
        should still go through _reject.
        """
        await queue.enqueue_event(
            TaskStatusUpdateEvent(
                task_id=ctx.task_id,
                context_id=ctx.context_id,
                status=TaskStatus(
                    state=TaskState.TASK_STATE_INPUT_REQUIRED,
                    message=Message(
                        message_id=ctx.message.message_id + "-clarify",
                        task_id=ctx.task_id,
                        context_id=ctx.context_id,
                        role=Role.ROLE_AGENT,
                        parts=[Part(text=msg)],
                    ),
                ),
            )
        )

    async def _reject(self, queue: EventQueue, ctx: RequestContext, msg: str) -> None:
        await queue.enqueue_event(
            TaskStatusUpdateEvent(
                task_id=ctx.task_id,
                context_id=ctx.context_id,
                status=TaskStatus(
                    state=TaskState.TASK_STATE_REJECTED,
                    message=Message(
                        message_id=ctx.message.message_id + "-rejected",
                        task_id=ctx.task_id,
                        context_id=ctx.context_id,
                        role=Role.ROLE_AGENT,
                        parts=[Part(text=msg)],
                    ),
                ),
            )
        )

    async def _fail(self, queue: EventQueue, ctx: RequestContext, msg: str) -> None:
        await queue.enqueue_event(
            TaskStatusUpdateEvent(
                task_id=ctx.task_id,
                context_id=ctx.context_id,
                status=TaskStatus(
                    state=TaskState.TASK_STATE_FAILED,
                    message=Message(
                        message_id=ctx.message.message_id + "-failed",
                        task_id=ctx.task_id,
                        context_id=ctx.context_id,
                        role=Role.ROLE_AGENT,
                        parts=[Part(text=msg)],
                    ),
                ),
            )
        )


class _NoInputError(Exception):
    """Raised when neither a DataPart nor a URL TextPart is present."""


def _format_validation_error(exc: ValidationError) -> str:
    """Render a Pydantic ValidationError as a clarification ask.

    Goal: an LLM caller reading this should have everything it needs
    to send a corrected message via send_message_to_task in one
    follow-up — no separate get_agent_card round trip.

    What we include:
      • a bullet list of field-level errors (loc + reason) so the
        caller knows what specifically to fix
      • a concrete sample payload that DOES validate, fenced as
        ```json so a downstream LLM can copy-paste-edit it
      • a one-line nudge about the input shape

    Note: we deliberately do NOT dump the JSON Schema. The A2A spec
    doesn't model schemas; the canonical channel for input shape is
    the skill's examples on the agent card. The example below is the
    same thing the skill registration ships in `examples`.
    """
    bullets: list[str] = []
    for err in exc.errors():
        loc = ".".join(str(p) for p in err.get("loc", ()))
        msg = err.get("msg", "invalid")
        bullets.append(f"- `{loc}`: {msg}")
    sample = json.dumps(_SAMPLE_AUDIT_PAYLOAD, indent=2)
    return (
        "I couldn't parse the input for the `security_audit` skill. "
        "Send a corrected payload as a `data` Part on this same task "
        "(use `send_message_to_task`).\n\n"
        "Specific issues:\n"
        + "\n".join(bullets)
        + "\n\nWorking example to copy-and-adapt:\n\n```json\n"
        + sample
        + "\n```\n\nMinimum: `target_url` is required. `intensity` "
        "defaults to `\"active\"`; choose `\"passive\"` against "
        "production. See the agent card's skill examples for more shapes."
    )


# Canonical clarification example. Mirrors one of the entries in the
# skill's registered `examples` list — keeping them in sync is a manual
# discipline (no autosync). Update both together if the AuditInput
# fields shift.
_SAMPLE_AUDIT_PAYLOAD = {
    "target_url": "https://staging.example.com",
    "scope": "site",
    "intensity": "passive",
    "exclude_paths": ["/admin/danger"],
    "max_duration_minutes": 30,
}


def _format_summary(result: AuditOutput) -> str:
    """Render a short Markdown summary the LLM caller can narrate.

    Stays under ~30 lines so a chat-style consumer doesn't get a wall
    of text. The full structured findings live in the DataPart for any
    caller that wants to filter, group, or render them in a custom UI.
    """
    s = result.summary.by_severity
    total = s.critical + s.high + s.medium + s.low + s.info

    lines: list[str] = [
        f"**Audit complete** — `{result.target}`",
        "",
        f"Found **{total}** finding{'s' if total != 1 else ''} "
        f"({s.critical} critical, {s.high} high, {s.medium} medium, "
        f"{s.low} low, {s.info} info).",
    ]

    # Top 5 by severity for the human-readable preview. Full list is
    # in the DataPart.
    severity_rank = {
        "critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4,
    }
    top = sorted(
        result.findings,
        key=lambda f: (severity_rank.get(f.severity.value, 5), f.title),
    )[:5]
    if top:
        lines.append("")
        lines.append("Top findings:")
        for f in top:
            loc = f" — `{f.url}`" if f.url else ""
            lines.append(f"- **[{f.severity.value}]** {f.title}{loc}")

    if total > len(top):
        lines.append("")
        lines.append(f"_Full list of {total} findings in the structured response (DataPart)._")

    return "\n".join(lines)
