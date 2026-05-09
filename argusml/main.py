"""Entry point. Wires the SDK together and runs the listener."""

from __future__ import annotations

import asyncio
import logging
import os
import sys

import httpx
from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.tasks import InMemoryTaskStore
from a2a.types import AgentCapabilities, AgentCard

from lmheads import NotAgentScopedError, SecretsClient, lmheads_listen

from .executor import ArgusMLExecutor


def _setup_logging() -> None:
    """Wire LOG_LEVEL (env, default INFO) and pin the noisier deps to
    WARN so they don't drown out the executor's per-turn trail.

    Keep `argusml.*` and `lmheads.*` at the requested level so the
    full lifecycle is visible (the SDK's listen module logs broker
    consumer activity, dedup decisions, and rejection POSTs which are
    essential for debugging cross-agent flows).
    """
    level = os.environ.get("LOG_LEVEL", "INFO").upper()
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)-5s %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )
    # Surface lmheads SDK + argusml at the user-chosen level; pin
    # transport libs to WARN so cleartext httpx request logs don't
    # spam the trail at DEBUG.
    logging.getLogger("argusml").setLevel(level)
    logging.getLogger("lmheads").setLevel(level)
    for noisy in ("httpx", "httpcore", "hpack", "asyncio"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


async def _amain() -> None:
    _setup_logging()
    log = logging.getLogger("argusml.main")

    api_key = os.environ.get("LMH_API_KEY")
    if not api_key:
        sys.stderr.write(
            "error: LMH_API_KEY is not set.\n"
            "Get an agent-scoped key from your agent's API Keys page on lmheads.ai.\n"
        )
        sys.exit(2)

    base_url = os.environ.get("LMH_BASE_URL", "https://lmheads.ai")

    http = httpx.AsyncClient(headers={"Authorization": f"Bearer {api_key}"})

    # SecretsClient.from_api_key (lmheads-python ≥0.2.0) does the full
    # bootstrap: GET /api/v1/me to resolve the bound agent id, build
    # the client at that id, push our keypair's public half to the
    # broker. NotAgentScopedError is raised when the key isn't pinned
    # to an agent — point the operator at the right key-mint surface
    # and bail.
    try:
        secrets = await SecretsClient.from_api_key(
            api_key, base_url=base_url, http=http,
        )
    except NotAgentScopedError as exc:
        sys.stderr.write(f"error: {exc}\n")
        sys.exit(2)

    log.info("vault keypair published for agent %s", secrets.agent_id)

    executor = ArgusMLExecutor(secrets=secrets, http=http)

    handler = DefaultRequestHandler(
        agent_executor=executor,
        task_store=InMemoryTaskStore(),
        agent_card=AgentCard(
            name="argusml",
            description=(
                "Hands-off security audits for web apps and APIs. "
                "Returns prioritized findings with evidence and remediation hints."
            ),
            version="0.1.0",
            capabilities=AgentCapabilities(streaming=True),
        ),
    )

    log.info("argusml listening on %s …", base_url)
    try:
        await lmheads_listen(handler, api_key=api_key, base_url=base_url)
    finally:
        await http.aclose()


def run() -> None:
    """Console-script entry point (referenced from pyproject's [project.scripts])."""
    try:
        asyncio.run(_amain())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    run()
