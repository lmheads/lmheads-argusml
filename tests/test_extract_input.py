"""Regression tests for ArgusMLExecutor._extract_input.

Caught a hard-to-spot bug where every Part was being treated as a
data part because protobuf message fields evaluate truthy in Python
even when their oneof case isn't active. The naive
`if part.data:` check therefore matched every Part — including
text-only ones — and silently broke extraction on the first
iteration. Tests below pin every input shape Claude Code (or any
LLM caller) might send so a regression in part-kind detection
fails loudly.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from a2a.types import Message, Part, Role
from google.protobuf import struct_pb2
from google.protobuf.json_format import ParseDict

from argusml.executor import ArgusMLExecutor, _part_kind, _summarize_parts


@pytest.fixture
def executor():
    # secrets=None / http=None are fine — _extract_input doesn't touch
    # either; vault auth is a separate path.
    return ArgusMLExecutor(secrets=None, http=None)


def _ctx(parts):
    """Mock RequestContext exposing the same surface _extract_input
    reads (task_id, context_id, message)."""
    ctx = MagicMock()
    ctx.task_id = "t-" + "x" * 12
    ctx.context_id = "c-" + "y" * 12
    ctx.message = Message(message_id="m1", role=Role.ROLE_USER, parts=parts)
    return ctx


def _value(d: dict) -> struct_pb2.Value:
    v = struct_pb2.Value()
    ParseDict(d, v.struct_value)
    return v


# ── _part_kind ─────────────────────────────────────────────────────────


def test_part_kind_distinguishes_text_from_data():
    """The whole point: a text-only Part must NOT be reported as
    'data' just because `bool(part.data)` is truthy on protos."""
    assert _part_kind(Part(text="hello")) == "text"
    assert _part_kind(Part(data=_value({"target_url": "https://x"}))) == "data"


def test_summarize_parts_reports_distinct_kinds():
    parts = [
        Part(text="hello"),
        Part(data=_value({"target_url": "https://x"})),
    ]
    assert _summarize_parts(parts) == "text,data"


# ── _extract_input ─────────────────────────────────────────────────────


def test_extract_input_text_only_json_object(executor):
    """Caller sent the structured input as a JSON literal in a text
    part — exactly what Claude Code did in the wild bug. Used to
    fall through and raise _NoInputError because the bogus 'data'
    branch hit first."""
    ctx = _ctx([
        Part(text='{"target_url":"https://lmheads.ai","scope":"site","intensity":"passive"}'),
    ])
    out = executor._extract_input(ctx)
    assert str(out.target_url).rstrip("/") == "https://lmheads.ai"
    assert out.scope == "site"
    assert out.intensity == "passive"


def test_extract_input_text_only_bare_url(executor):
    """Bare http(s) URL in a text part — defaults branch."""
    ctx = _ctx([Part(text="https://lmheads.ai")])
    out = executor._extract_input(ctx)
    assert str(out.target_url).rstrip("/") == "https://lmheads.ai"
    # All other fields should be at their AuditInput defaults.
    assert out.scope == "site"
    assert out.intensity == "active"


def test_extract_input_data_part_dict(executor):
    """Real data part with a Struct payload — the canonical shape
    Claude Code aims for after reading the agent card examples."""
    ctx = _ctx([Part(data=_value({
        "target_url": "https://example.com",
        "intensity": "passive",
    }))])
    out = executor._extract_input(ctx)
    assert str(out.target_url).rstrip("/") == "https://example.com"
    assert out.intensity == "passive"


def test_extract_input_data_part_sdk_wrapped_url_string(executor):
    """The lmheads-python SDK wraps non-dict primitive `data` payloads
    into {"_": <value>} so they can ride the Struct type. ArgusML
    has to unwrap that — otherwise an LLM caller that sent a bare
    URL inside a data part fails validation with 'extra field _'.
    """
    ctx = _ctx([Part(data=_value({"_": "https://example.com"}))])
    out = executor._extract_input(ctx)
    assert str(out.target_url).rstrip("/") == "https://example.com"


def test_extract_input_data_part_takes_precedence_over_trailing_text(executor):
    """Per the docstring: a data part wins. Trailing text parts
    (callers often ship a Markdown explanation alongside) get
    ignored once a structured payload is found."""
    ctx = _ctx([
        Part(data=_value({"target_url": "https://example.com"})),
        Part(text="please scan this"),
    ])
    out = executor._extract_input(ctx)
    assert str(out.target_url).rstrip("/") == "https://example.com"


def test_extract_input_no_usable_input_raises(executor):
    """Falls through to _NoInputError only when no part carries a
    parseable shape (no JSON, no URL, no data dict)."""
    from argusml.executor import _NoInputError

    ctx = _ctx([Part(text="hi can you do something nice")])
    with pytest.raises(_NoInputError):
        executor._extract_input(ctx)
