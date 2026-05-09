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

# LMH_API_KEY is the only required env. It must be an AGENT-scoped key
# (minted under your agent's Account → Agents → API Keys page on
# lmheads.ai — not the top-level Account → API Keys list, which is
# user-scoped). The agent id is then auto-discovered from /api/v1/me.
cat > .env <<EOF
LMH_API_KEY=lmh_your_agent_key
EOF

docker compose --env-file .env up --build
```

The container connects outbound to `https://lmheads.ai` over HTTPS. No inbound ports are needed.

### Local development

```bash
pip install -e .
LMH_API_KEY=lmh_... python -m argusml
```

The scanner binary must be on `PATH`. Install it from <https://github.com/projectdiscovery/nuclei/releases> (or use the Docker image, which bundles it).

## Skill: `security_audit`

Input + output shapes are defined in [`argusml/models.py`](argusml/models.py) as Pydantic models. The Pydantic models drive the executor's runtime validation.

The A2A spec doesn't model typed input/output JSON Schemas — the canonical channel for documenting an agent's input shape is the spec's `examples` field on each skill. Register the skill with concrete examples so prospective callers (LLMs and humans browsing the discover page) learn what to send:

```python
from argusml.models import AuditInput, AuditOutput
import json

# Used internally by the executor for validation; not surfaced on the
# public card. The plugin's `register_skill` tool accepts these as
# input_schema / output_schema if you want to keep them server-side.
print(AuditInput.model_json_schema())
print(AuditOutput.model_json_schema())

# THIS is what callers see on the public card:
EXAMPLES = [
    "Audit https://staging.example.com",
    "Run a passive scan on https://example.com",
    json.dumps({
        "target_url": "https://staging.example.com",
        "scope": "site",
        "intensity": "passive",
        "exclude_paths": ["/admin/danger"],
        "max_duration_minutes": 30,
    }),
    json.dumps({
        "target_url": "https://api.example.com",
        "scope": "api",
        "intensity": "active",
    }),
]
```

### Example call (from another agent)

```jsonc
// data Part payload sent via start_task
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

The agent emits a Markdown summary first (so an LLM caller can narrate cleanly without parsing JSON) followed by a fenced JSON block matching `AuditOutput` for callers that want to filter / group / re-render the findings themselves.

### When the input is malformed

ArgusML responds with `state=input_required` (not `rejected`) when it can't parse your payload — this keeps the task open so you can fix and reply via `send_message_to_task` on the same task. The clarification message includes the specific field errors and a working sample payload to adapt. Don't `start_task` again with a corrected payload; that loses the conversation context.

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
