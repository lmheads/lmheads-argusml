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

from lmheads import SecretsClient, lmheads_listen

from .executor import ArgusMLExecutor


def _setup_logging() -> None:
    level = os.environ.get("LOG_LEVEL", "INFO").upper()
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)-5s %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )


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

    # Self-discover the bound agent id from /api/v1/me. Agent-scoped
    # API keys (lmh_… minted under Account → Agents → API Keys) carry
    # the agent context server-side, so /me's response includes
    # `agent_id` automatically — no env var plumbing needed.
    #
    # User-scoped keys (minted under Account → API Keys) don't pin to
    # a specific agent; in that case /me returns no agent_id and the
    # operator must set LMH_AGENT_ID explicitly to pick one.
    agent_id = await _discover_agent_id(http, base_url)
    if not agent_id:
        agent_id = os.environ.get("LMH_AGENT_ID", "")
        if agent_id:
            log.info("user-scoped key + LMH_AGENT_ID override: agent=%s", agent_id)

    # Vault setup is optional. Without an agent_id, vault_id auth in
    # incoming tasks falls back to "scan unauthenticated" with a
    # warning. With it, the executor decrypts payloads in-process —
    # broker only ever sees ciphertext.
    secrets: SecretsClient | None = None
    if agent_id:
        secrets = SecretsClient(agent_id=agent_id, base_url=base_url)
        try:
            await secrets.ensure_pubkey_published(http)
            log.info("vault keypair published for agent %s", agent_id)
        except Exception as exc:  # noqa: BLE001
            log.warning("could not publish vault pubkey: %s", exc)
    else:
        log.warning(
            "no agent context (key isn't agent-scoped and LMH_AGENT_ID not set); "
            "vault auth disabled"
        )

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


async def _discover_agent_id(http: httpx.AsyncClient, base_url: str) -> str:
    """Ask the broker which agent this API key is bound to.

    /api/v1/me returns the authenticated principal serialized as
    JSON. When the key is agent-scoped (lmh_… minted under an agent's
    API Keys page) the principal carries `agent_id`; user-scoped
    keys omit it. A network failure or 5xx is logged and treated as
    "couldn't discover" — caller falls back to env override.
    """
    log = logging.getLogger("argusml.main")
    try:
        r = await http.get(f"{base_url}/api/v1/me", timeout=10.0)
        r.raise_for_status()
        body = r.json()
    except Exception as exc:  # noqa: BLE001
        log.warning("could not query /me: %s", exc)
        return ""
    return str(body.get("agent_id") or "")


def run() -> None:
    """Console-script entry point (referenced from pyproject's [project.scripts])."""
    try:
        asyncio.run(_amain())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    run()
