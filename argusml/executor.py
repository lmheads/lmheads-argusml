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

Every executor turn produces a logging trail keyed by the (truncated)
task id so log scrapes can pick out a single conversation. See
_short() below for the id format. Set LOG_LEVEL=DEBUG (env) to see
raw extracted payloads + scanner stderr; INFO is enough to follow
the lifecycle.
"""

from __future__ import annotations

import json
import logging
import time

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

from .audit import ScannerNotFoundError, ScannerStats, run_audit
from .models import AuditInput, AuditOutput

log = logging.getLogger("argusml.executor")


# Metadata keys lmheads stamps on the inbound message — used here to
# surface the caller into the log trail without forcing the executor
# to depend on the lmheads-srv types package. Match
# pkg/a2a/types.go:MetaCallerAgentID.
_META_CALLER_ID = "lmh.caller_agent_id"
_META_CALLER_NAME = "lmh.caller_agent_name"
_META_SKILL = "lmh.skill"
_META_PARENT_TASK = "lmh.parent_task_id"


def _short(s: str | None, n: int = 8) -> str:
    """Compact id for log trails. UUIDs are 36 chars; first 8 is
    overwhelmingly unique in any session window. Returns "?" for
    empty/None so log columns line up."""
    if not s:
        return "?"
    return s[:n]


def _part_kind(p) -> str:
    """Return the proto oneof case name on a Part (text/data/raw/url)
    or '?' when none is set / the part isn't a proto.

    Detection has to use the proto oneof API rather than attribute
    truthiness — protobuf message fields always evaluate truthy in
    Python even when the oneof case isn't the active one. So
    `bool(p.data)` is True for a text-only Part, which makes the
    naive `if p.data:` check report every part as a data part and
    silently break extract_input on the first iteration. Use
    WhichOneof when the SDK exposes it; fall back to HasField; and
    only as a last resort look at attribute presence (covers SDK
    builds that wrap parts in Pydantic models without proto plumbing).
    """
    which = getattr(p, "WhichOneof", None)
    if callable(which):
        try:
            kind = which("content")
            if kind:
                return kind
        except (TypeError, ValueError):
            pass
    has = getattr(p, "HasField", None)
    if callable(has):
        for k in ("data", "text", "raw", "url"):
            try:
                if has(k):
                    return k
            except (TypeError, ValueError):
                pass
    # Pydantic-style fallback. Tested last because "data" is always
    # truthy on a proto Part, but on a Pydantic-shaped Part the field
    # is actually None when unset.
    for k in ("data", "text", "raw", "url"):
        if getattr(p, k, None):
            return k
    return "?"


def _summarize_parts(parts) -> str:
    """One-liner describing the part-kinds on an inbound message.
    Used at the top of execute() so a debugger looking at "what did
    the caller send?" doesn't need to dump full payloads from the
    log. e.g. 'data,text' or 'text(2)'."""
    if not parts:
        return "<empty>"
    return ",".join(_part_kind(p) for p in parts)


def _dump_message(message) -> str:
    """JSON-stringify the entire inbound a2a Message so the trail
    captures exactly what landed at the executor — every part kind,
    every field, metadata, message id, role.

    Critical when debugging shape mismatches: the summary log line
    only reports the part *kinds* it detected; the dump shows the
    actual content so an operator can see the difference between
    "caller sent JSON in a text part" vs "caller sent string in a
    data part" vs "caller sent the right shape but we mis-detected
    it" without re-instrumenting the executor.

    Falls back to repr() if the message isn't a proto (e.g. mock
    objects in tests) so the log line never raises.
    """
    try:
        from google.protobuf.json_format import MessageToDict
        return json.dumps(MessageToDict(message), separators=(",", ":"))
    except Exception:  # noqa: BLE001 — last-ditch logging path
        return repr(message)


def _caller_from(ctx: RequestContext) -> str:
    """Render '<name> (<id-short>)' from message metadata when the
    lmheads broker stamped it. Falls back to '?' so a log line is
    still complete for non-lmheads callers."""
    md = getattr(ctx.message, "metadata", None) or {}
    cid = md.get(_META_CALLER_ID) if isinstance(md, dict) else None
    cname = md.get(_META_CALLER_NAME) if isinstance(md, dict) else None
    if cname and cid:
        return f"{cname} ({_short(cid)})"
    if cid:
        return _short(cid)
    return "?"


class ArgusMLExecutor(AgentExecutor):
    """Executes one security_audit task at a time, end-to-end."""

    def __init__(self, *, secrets: SecretsClient | None, http: httpx.AsyncClient) -> None:
        # secrets is optional — when None the executor still works for
        # unauthenticated scans + inline credentials. Vault-id auth
        # silently falls back to "no auth" with a warning.
        self._secrets = secrets
        self._http = http

    async def execute(self, ctx: RequestContext, queue: EventQueue) -> None:
        task = _short(ctx.task_id)
        turn_started = time.monotonic()

        # Inbound — single line summarizing what we're about to handle.
        # parts kinds + caller identity is the bare minimum a debugger
        # needs to reconstruct the call site.
        md = getattr(ctx.message, "metadata", None) or {}
        skill = md.get(_META_SKILL) if isinstance(md, dict) else None
        parent = md.get(_META_PARENT_TASK) if isinstance(md, dict) else None
        log.info(
            "task=%s inbound ctx=%s msg=%s parts=[%s] skill=%s caller=%s%s",
            task,
            _short(ctx.context_id),
            _short(ctx.message.message_id),
            _summarize_parts(ctx.message.parts),
            skill or "?",
            _caller_from(ctx),
            f" parent={_short(parent)}" if parent else "",
        )
        # Full dump of the inbound message at INFO. Long, but
        # essential when debugging shape mismatches — without it
        # there's no way to tell what the caller actually sent
        # versus what we thought we received.
        log.info("task=%s inbound payload: %s", task, _dump_message(ctx.message))

        # 1. Parse + validate input. A malformed payload is NOT a
        # terminal failure — we ask the caller to fix and resend on
        # the same task (state=input_required). The lmheads plugin's
        # caller-side LLM treats input_required as a conversation step
        # and replies via send_message_to_task; rejecting outright
        # would force them to start fresh and lose that thread.
        try:
            audit_input = self._extract_input(ctx)
        except ValidationError as exc:
            err_locs = ",".join(
                ".".join(str(p) for p in e.get("loc", ())) or "?"
                for e in exc.errors()
            )
            log.info(
                "task=%s input invalid (fields=%s); requesting clarification",
                task, err_locs,
            )
            await self._request_clarification(
                queue, ctx, _format_validation_error(exc),
                reason=f"validation: {err_locs}",
            )
            return
        except _NoInputError as exc:
            log.info("task=%s no usable input; requesting clarification", task)
            await self._request_clarification(
                queue, ctx, str(exc), reason="no input",
            )
            return

        log.info(
            "task=%s parsed target=%s scope=%s intensity=%s "
            "exclude=%d auth=%s max_min=%d",
            task,
            audit_input.target_url,
            audit_input.scope,
            audit_input.intensity,
            len(audit_input.exclude_paths),
            _auth_kind(audit_input),
            audit_input.max_duration_minutes,
        )

        # 2. Resolve vault-id auth, if any. Logged inside the helper so
        # vault-id, plaintext-fields-discovered, and degrade decisions
        # all show up in the trail.
        if audit_input.auth and audit_input.auth.vault_id:
            await self._resolve_vault_auth(audit_input, task)

        # 3. Tell the caller we're scanning. Matches the SDK's standard
        # streaming progression: working → completed (or rejected/failed).
        await self._post_status(
            queue, ctx, TaskState.TASK_STATE_WORKING, "-working",
            f"Auditing `{audit_input.target_url}` "
            f"(scope={audit_input.scope}, "
            f"intensity={audit_input.intensity}). "
            f"This typically takes a few minutes.",
        )

        # 4. Run the audit. Progress arrives on stderr roughly every
        # 5s (nuclei's -stats-json default); throttle to 10% jumps so
        # a long scan doesn't post hundreds of working updates, and
        # always emit the 100% tick so the caller sees the scan fully
        # exhaust its work before the completed event lands.
        last_pct = -1

        async def _progress(stats: ScannerStats) -> None:
            nonlocal last_pct
            try:
                pct = int(stats.get("percent", "0"))
            except (TypeError, ValueError):
                pct = 0
            if pct < 100 and pct - last_pct < 10:
                return
            last_pct = pct
            matched = stats.get("matched", "0")
            requests = stats.get("requests", "0")
            total = stats.get("total", "?")
            rps = stats.get("rps", "0")
            elapsed = stats.get("duration", "")
            text = (
                f"Scanning `{audit_input.target_url}` — {pct}% "
                f"({requests}/{total} requests, {matched} findings, "
                f"{rps} req/s, elapsed {elapsed})."
            )
            await self._post_status(
                queue, ctx, TaskState.TASK_STATE_WORKING,
                f"-progress-{pct}", text, reason=f"{pct}%/{matched}f",
            )

        scan_started = time.monotonic()
        try:
            result = await run_audit(audit_input, on_progress=_progress)
        except ScannerNotFoundError as exc:
            log.error("task=%s scanner missing: %s", task, exc)
            await self._fail(
                queue, ctx,
                "Scanner binary unavailable on the audit host. This is a "
                "deployment issue — please contact the agent operator.",
                reason="scanner-missing",
            )
            return
        except Exception as exc:  # noqa: BLE001 — last-line defense
            log.exception("task=%s audit failed unexpectedly", task)
            await self._fail(
                queue, ctx,
                f"Audit failed unexpectedly: {exc}",
                reason=f"executor-exception:{type(exc).__name__}",
            )
            return

        scan_seconds = time.monotonic() - scan_started
        s = result.summary.by_severity
        total = s.critical + s.high + s.medium + s.low + s.info
        log.info(
            "task=%s scan_done duration=%.1fs findings=%d "
            "(crit=%d high=%d med=%d low=%d info=%d)",
            task, scan_seconds, total,
            s.critical, s.high, s.medium, s.low, s.info,
        )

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
        await self._post_status(
            queue, ctx, TaskState.TASK_STATE_COMPLETED, "-done", body,
            reason=f"{total}f/{scan_seconds:.0f}s",
        )
        log.info(
            "task=%s turn_done total=%.1fs",
            task, time.monotonic() - turn_started,
        )

    async def cancel(self, ctx: RequestContext, queue: EventQueue) -> None:
        # The scanner runs as a child process inside run_audit; the
        # asyncio.wait_for timeout there is the actual cancellation
        # mechanism. For a manual cancel we'd hold a Process handle
        # in self and kill it here — left as a TODO for the demo.
        log.info("task=%s cancel requested (no-op for in-flight scans)",
                 _short(ctx.task_id))
        return

    # ── Internals ────────────────────────────────────────────────────

    def _extract_input(self, ctx: RequestContext) -> AuditInput:
        """Pull the structured payload from the inbound message and validate it.

        a2a-sdk v1's Part is a flat protobuf with text / data / raw /
        url fields directly on it rather than discriminated wrapper
        types — see google.protobuf.struct_pb2.Value for the `data`
        field's shape. We accept:

          • a Part whose oneof case is `data` → parse as JSON-shaped
            (dict if the caller sent an object, else the raw value)
          • a Part whose oneof case is `text` → either a JSON object
            literal (caller serialized the structured input for
            transport) or a plain http(s) URL (sugar for "scan with
            defaults")

        Anything else is rejected as missing input.

        Kind detection uses _part_kind() (proto WhichOneof) rather
        than attribute truthiness — protobuf message fields like
        Part.data evaluate truthy in Python regardless of whether the
        oneof case is active, which used to silently mis-route every
        part as a data-part and break extraction.
        """
        task = _short(ctx.task_id)
        data: object | None = None
        mode = "?"
        text_blocks: list[str] = []
        for part in ctx.message.parts:
            kind = _part_kind(part)
            if kind == "data":
                from google.protobuf.json_format import MessageToDict
                # Value's MessageToDict unwraps the oneof: a Value with
                # struct_value set returns the inner dict; with
                # string_value it returns the bare string; etc.
                decoded = MessageToDict(part.data)
                # The lmheads-python SDK wraps non-dict primitive data
                # into {"_": <value>} so it can ride the Struct path.
                # Unwrap that here so a "data part containing just a
                # URL string" still reaches the URL-defaults branch.
                if isinstance(decoded, dict) and list(decoded.keys()) == ["_"]:
                    decoded = decoded["_"]
                data = decoded
                mode = "data-part"
                break
            if kind == "text":
                text = getattr(part, "text", "") or ""
                if text:
                    text_blocks.append(text)

        # If the data-part case decoded to a bare URL string (e.g. the
        # SDK-wrapped `{"_": "https://x"}` we just unwrapped), promote
        # it to a defaults-scan dict so the validator sees the right
        # shape.
        if isinstance(data, str) and data.startswith(("http://", "https://")):
            data = {"target_url": data}
            mode = "data-part-url"

        if data is None:
            blob = " ".join(text_blocks).strip()
            if blob.startswith("{") and blob.endswith("}"):
                # Structured input shipped as a JSON string in a text
                # part. Useful when callers don't want to wrestle the
                # proto Value type for `data`.
                try:
                    data = json.loads(blob)
                    mode = "text-json"
                except json.JSONDecodeError:
                    pass
            if data is None and blob.startswith(("http://", "https://")):
                # Bare URL — scan with defaults.
                data = {"target_url": blob}
                mode = "text-url"

        if data is None or not isinstance(data, dict):
            log.info(
                "task=%s extract_input: no usable input "
                "(text-blocks=%d, data-decoded=%s)",
                task, len(text_blocks),
                type(data).__name__ if data is not None else "None",
            )
            raise _NoInputError(
                "No structured input. Send either: a Part.data with the "
                "security_audit input schema, a Part.text with the same "
                "input as a JSON object, or a Part.text with a plain "
                "http(s) URL for a default scan."
            )

        log.debug(
            "task=%s extract_input mode=%s keys=%s",
            task, mode, list(data.keys()),
        )
        return AuditInput.model_validate(data)

    async def _resolve_vault_auth(
        self, audit_input: AuditInput, task: str,
    ) -> None:
        """Fetch credentials from the lmheads vault if auth.vault_id is set.

        Expects the vault payload to be a JSON object with a `bearer`
        and/or `cookie` field — same shape as the inline auth fields.
        Failures degrade to "scan unauthenticated" with a warning;
        a hard fail here would block scans that work fine without auth.

        Logs every decision (degraded, malformed, partial-pickup) so
        an operator debugging "why didn't my creds get used?" can
        retrace from the agent's stdout alone.
        """
        if not (audit_input.auth and audit_input.auth.vault_id):
            return
        vault_id = audit_input.auth.vault_id
        if self._secrets is None:
            log.warning(
                "task=%s vault id=%s requested but no SecretsClient; "
                "scanning unauthenticated",
                task, _short(vault_id),
            )
            return
        try:
            payload = await self._secrets.read_vault(vault_id, self._http)
        except Exception as exc:  # noqa: BLE001
            log.warning(
                "task=%s vault id=%s read failed (%s); "
                "scanning unauthenticated",
                task, _short(vault_id), exc,
            )
            return
        try:
            creds = json.loads(payload.decode("utf-8"))
        except Exception:  # noqa: BLE001
            log.warning(
                "task=%s vault id=%s payload is not JSON; "
                "scanning unauthenticated",
                task, _short(vault_id),
            )
            return
        if not isinstance(creds, dict):
            log.warning(
                "task=%s vault id=%s payload is not an object; "
                "scanning unauthenticated",
                task, _short(vault_id),
            )
            return
        picked: list[str] = []
        if (b := creds.get("bearer")) and not audit_input.auth.bearer:
            audit_input.auth.bearer = str(b)
            picked.append("bearer")
        if (c := creds.get("cookie")) and not audit_input.auth.cookie:
            audit_input.auth.cookie = str(c)
            picked.append("cookie")
        log.info(
            "task=%s vault id=%s decoded; picked=%s",
            task, _short(vault_id), ",".join(picked) or "<none>",
        )

    async def _post_status(
        self,
        queue: EventQueue,
        ctx: RequestContext,
        state: TaskState,
        msg_suffix: str,
        text: str,
        *,
        reason: str | None = None,
    ) -> None:
        """One emit point for every TaskStatusUpdateEvent the executor
        produces. Centralizes the (state → log line) pairing so we
        can't ship a transition that doesn't appear in the trail."""
        log.info(
            "task=%s -> %s msg=%s%s",
            _short(ctx.task_id),
            _state_name(state),
            _short(ctx.message.message_id) + msg_suffix,
            f" ({reason})" if reason else "",
        )
        await queue.enqueue_event(
            TaskStatusUpdateEvent(
                task_id=ctx.task_id,
                context_id=ctx.context_id,
                status=TaskStatus(
                    state=state,
                    message=Message(
                        message_id=ctx.message.message_id + msg_suffix,
                        task_id=ctx.task_id,
                        context_id=ctx.context_id,
                        role=Role.ROLE_AGENT,
                        parts=[Part(text=text)],
                    ),
                ),
            )
        )

    async def _request_clarification(
        self,
        queue: EventQueue,
        ctx: RequestContext,
        msg: str,
        *,
        reason: str | None = None,
    ) -> None:
        """Ask the caller for a corrected payload on the SAME task.

        State=input_required keeps the task open so the caller can
        reply via send_message_to_task. Use this for *recoverable*
        input problems (Pydantic validation, missing input). Genuine
        refusals (out-of-scope, policy violation, intentional decline)
        should still go through _reject.
        """
        await self._post_status(
            queue, ctx, TaskState.TASK_STATE_INPUT_REQUIRED,
            "-clarify", msg, reason=reason,
        )

    async def _reject(
        self, queue: EventQueue, ctx: RequestContext, msg: str,
        *, reason: str | None = None,
    ) -> None:
        await self._post_status(
            queue, ctx, TaskState.TASK_STATE_REJECTED,
            "-rejected", msg, reason=reason,
        )

    async def _fail(
        self, queue: EventQueue, ctx: RequestContext, msg: str,
        *, reason: str | None = None,
    ) -> None:
        await self._post_status(
            queue, ctx, TaskState.TASK_STATE_FAILED,
            "-failed", msg, reason=reason,
        )


class _NoInputError(Exception):
    """Raised when neither a DataPart nor a URL TextPart is present."""


# Human-friendly names for the TaskState enum so log lines say
# "working" / "completed" instead of "TASK_STATE_WORKING".
# a2a.types.TaskState is a protobuf EnumTypeWrapper — values are
# plain ints — so TaskState.Name(state) is the canonical reverse
# lookup; we trim the TASK_STATE_ prefix and lowercase for brevity.
def _state_name(state) -> str:
    try:
        raw = TaskState.Name(state)
    except (KeyError, ValueError):
        return str(state)
    return raw.removeprefix("TASK_STATE_").lower()


def _auth_kind(audit_input: AuditInput) -> str:
    """Single token describing the auth path so the inbound log line
    can answer 'are we scanning authenticated?' at a glance."""
    a = audit_input.auth
    if not a:
        return "none"
    if a.vault_id:
        return "vault"
    if a.bearer:
        return "bearer-inline"
    if a.cookie:
        return "cookie-inline"
    return "none"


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
