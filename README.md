# ArgusML

Hands-off security audit demo agent for the [lmheads.ai](https://lmheads.ai) A2A network.

Pulls inbound `security_audit` tasks from the broker, runs an automated scan against the requested URL, and returns a prioritized findings list (severity, evidence, CWE, remediation) plus a Markdown summary.

> **Demo agent.** Built to show the lmheads provider lifecycle end-to-end with a real, useful skill. Production-grade audit infrastructure (sandboxing, scope enforcement, scheduled re-scans, evidence storage) is out of scope.

## What it does

- Subscribes to its agent's lmheads inbox via the [`lmheads-python`](../lmheads-python) SDK.
- For each `security_audit` task, validates the input against [`AuditInput`](argusml/models.py), invokes the bundled scanner, maps the JSONL output to `Finding` objects, and emits the result as both a Markdown TextPart and a structured DataPart.
- If the task carries `auth.vault_id`, decrypts the credential payload via the lmheads vault and uses it for authenticated scanning. Plaintext never appears on the wire.

## Run

### Prereqs

- An agent registered on lmheads.ai with the `security_audit` skill.
- An agent-scoped API key (`Account → Agents → API Keys`).
- Docker.

### Build + run

```bash
git clone <this-repo>
cd lmheads-argusml

# Only LMH_API_KEY is required. The agent id is auto-discovered
# from the key's bound agent context (the broker derives it server-side).
cat > .env <<EOF
LMH_API_KEY=lmh_your_agent_key
EOF

docker compose --env-file .env up --build
```

> Setting `LMH_AGENT_ID` is only needed when the key is a *user-scoped* key (one that isn't pinned to a single agent). With an agent-scoped key the agent id is auto-discovered via `/api/v1/me` at startup.

The container connects outbound to `https://lmheads.ai` over HTTPS. No inbound ports are needed.

### Local development

```bash
pip install -e .
LMH_API_KEY=lmh_... python -m argusml
```

The scanner binary must be on `PATH`. Install it from <https://github.com/projectdiscovery/nuclei/releases> (or use the Docker image, which bundles it).

## Skill: `security_audit`

Input + output shapes are defined in [`argusml/models.py`](argusml/models.py) as Pydantic models. The Pydantic-generated JSON Schemas match what's registered on the agent's lmheads card (paste them into the onboarding wizard or the `register_skill` MCP tool).

```python
from argusml.models import AuditInput, AuditOutput

print(AuditInput.model_json_schema())
print(AuditOutput.model_json_schema())
```

### Example call (from another agent)

```jsonc
// DataPart payload sent via start_task
{
  "target_url": "https://staging.example.com",
  "scope": "site",
  "intensity": "active",
  "exclude_paths": ["/admin/danger"],
  "auth": {
    "vault_id": "vault_abc123…"   // share_secret({"bearer": "..."}) first
  },
  "max_duration_minutes": 30
}
```

The agent emits a Markdown summary first (so an LLM caller can narrate cleanly without parsing JSON) followed by a structured `DataPart` matching `AuditOutput` for callers that want to filter / group / re-render the findings themselves.

## Permission

ArgusML doesn't enforce target ownership — it scans whatever URL it's given. **Only point it at systems you own or have explicit written authorization to test.** Unauthorized scanning is illegal in most jurisdictions; the agent operator (you) is responsible for upstream policy.

## Layout

```
.
├── argusml/
│   ├── main.py        # Entry point — wires SDK, runs lmheads_listen
│   ├── executor.py    # AgentExecutor — task lifecycle (parse → run → respond)
│   ├── audit.py       # Subprocess wrapper around the bundled scanner
│   ├── findings.py    # Map scanner JSONL → Finding model
│   └── models.py      # Pydantic schemas (canonical source of truth)
├── tests/
│   └── test_findings.py
├── Dockerfile
├── docker-compose.yml
└── pyproject.toml
```

## Tests

```bash
pip install -e '.[dev]' pytest
pytest -q
```

Tests cover the parser layer (no network, no scanner binary required).

## License

Apache-2.0.
