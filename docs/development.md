# Development Guide

## Project Setup for Development

```bash
# Clone with submodules
git clone --recurse-submodules https://github.com/your-org/patchpoc.git
cd patchpoc

# Install development dependencies
make dev-install
make tui-install
```

## Code Quality

### Linting

```bash
make lint
```

Uses [Ruff](https://github.com/astral-sh/ruff) with line-length=100.

### Formatting

```bash
make format
```

Uses [Black](https://github.com/psf/black) (line-length=100, Python 3.12 target) + Ruff auto-fix.

### Type Checking

```bash
make type-check
```

Uses [mypy](https://mypy-lang.org/) with strict return-type warnings.

## Testing

```bash
# Run all tests
make test

# Run with coverage
make test-cov

# Python plus OpenTUI checks
make check-all

# Frontend checks individually
make tui-typecheck
make tui-test
make tui-build

# Run specific test file
python -m pytest tests/test_models.py -v

# Run specific test
python -m pytest tests/test_models.py::test_candidate_function_valid -v
```

### Test Structure

```
tests/
├── __init__.py
├── test_models.py    # 15 tests - Pydantic model validation
└── test_config.py    # 9 tests - LLM configuration loading
```

**`test_models.py`** validates:
- Model construction with valid data
- Field validation (CVSS range, confidence range)
- Enum values for SeverityLevel
- Default values for optional fields
- Nested model composition

**`test_config.py`** validates:
- Default configuration loading
- Environment variable overrides
- Per-agent model selection
- API key resolution logic
- Model string generation with provider prefixes

Frontend tests live in `tui/test/`. Protocol and reducer tests use representative NDJSON
under `tui/test/fixtures/`; layout tests render 160×45, 110×30, 90×25, 70×22, and 50×16
terminals; interaction and clipboard tests cover focus, selection, scroll, filters, and stop.

## Structured Runtime Development

### Event schema

`patchpoc.runtime.events.EventEnvelope` is the only wire model. Keep its schema version,
event names, groups, categories, and statuses synchronized with `tui/src/protocol.ts`.
Messages and operation previews are intentionally bounded and stripped of terminal control
sequences. New event data must be JSON-serializable and must describe a generic capability
or piece of evidence, never a specific binary, product, CVE, function, crash, or filename.

### Event sink and context

`event_scope()` uses `ContextVar` nesting for run, scope, candidate, frontier round,
analysis round, stage, and agent role. Use the common scope-ID builder rather than composing
IDs in individual emitters or in TypeScript. Candidate worker threads must enter their own
scope context.

Structured runs configure a composite of the thread-safe stdout and audit JSONL sinks. An
operation completion or failure must reuse the ID from its corresponding start event. Keep
full redacted audit/provenance writes in the existing LLM hooks; UI events are summaries,
not replacements for evidence.

### Frontend reducer

The backend process manager treats stdout as protocol-only, retains partial lines across
chunks, validates every envelope, and routes stderr to diagnostics. The reducer owns all
derived run/candidate/scope/operation/artifact state. Components should consume selectors
and preserve view-only state such as selected scope, tab, layout screen, and per-scope scroll
offsets. Do not add a second state library or infer identities in the frontend.

The build uses the official `@opentui/solid/bun-plugin`; runtime packages remain external in
the portable JavaScript bundle so Bun installs only the native OpenTUI package matching the
host. Do not commit `tui/dist/` or a platform-specific compiled executable.

### Writing New Tests

Tests do not require CrewAI installed - all agent/crew imports are lazy-loaded. Test Pydantic models and config directly:

```python
from schemas.models import VulnerabilityFinding, SeverityLevel

def test_finding_cvss_range():
    """CVSS estimate must be 0.0-10.0."""
    import pytest
    with pytest.raises(ValueError):
        VulnerabilityFinding(
            function_name="test",
            function_address="0x1000",
            vulnerability_type="Buffer Overflow",
            cwe_id="CWE-120",
            root_cause="Missing bounds check",
            severity=SeverityLevel.HIGH,
            cvss_estimate=11.0,  # Invalid
            exploitability="RCE",
            attack_vectors=["network"],
            confidence=0.9,
        )
```

---

## Architecture Decisions

### Lazy Imports for CrewAI

All `crewai` imports are deferred to runtime inside factory functions. This allows:
- Testing without CrewAI installed
- Importing schemas/config in isolation
- IDE autocompletion via `TYPE_CHECKING` guards

```python
from __future__ import annotations
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent

def create_codeql_query_agent(tools=None, **kwargs) -> "Agent":
    from crewai import Agent  # Deferred import
    return Agent(...)
```

### Pydantic Over BAML

The old codebase used BAML for structured LLM outputs. The new architecture uses Pydantic models directly via CrewAI's `output_pydantic` task parameter:

```python
task = Task(
    description="...",
    agent=agent,
    output_pydantic=CodeQLQueryResult,  # CrewAI validates output
)
```

### Query-Only MCP Servers

MCP servers never trigger computation. This ensures:
- Preprocessing is deterministic and cacheable
- MCP servers can be restarted without re-running analysis
- Multiple analysis runs can share the same preprocessed data

---

## Adding a New Agent

1. **Define the output schema** in `src/patchpoc/schemas/models.py`:
   ```python
   class NewAgentResult(BaseModel):
       field_name: str = Field(description="...")
   ```

2. **Create the agent factory** in `agents/new_agent.py`:
   ```python
   def create_new_agent(tools=None, llm=None):
       from crewai import Agent
       return Agent(
           role="New Agent Role",
           goal="What the agent accomplishes",
           backstory="Agent's expertise and background",
           tools=tools or [],
           llm=llm or get_llm("new_agent"),
           verbose=True,
           allow_delegation=False,
       )
   ```

3. **Create the task** in `agents/tasks/new_agent_task.py`:
   ```python
   def create_new_task(agent, context_task=None):
       from crewai import Task
       return Task(
           description="Detailed instructions...",
           expected_output="What the output should contain",
           agent=agent,
           context=[context_task] if context_task else [],
           output_pydantic=NewAgentResult,
       )
   ```

4. **Add to crew** in `agents/crew.py`:
   ```python
   # Add to agents list and tasks list
   ```

5. **Add per-agent model config** in `.env.example`:
   ```dotenv
   PATCHPOC_LLM_AGENT_MODELS={"new_agent":"gpt-4o"}
   ```

## Adding a New MCP Tool

1. **Add the tool function** to the appropriate server:
   ```python
   @mcp.tool()
   def new_tool(param: str) -> str:
       """Description shown to agents."""
       result = process(param)
       return json.dumps(result)
   ```

2. **Test the tool** by running the server standalone and calling:
   ```bash
   curl -X POST http://localhost:8891/tools/new_tool \
       -H "Content-Type: application/json" \
       -d '{"param": "value"}'
   ```

## Adding a New Extractor

1. **Create extractor** in `preprocessor/extractor/extractors/`:
   ```python
   from .base import BaseExtractor

   class NewExtractor(BaseExtractor):
       def extract(self):
           self.trap.write_tuple("relation_name", ...)
   ```

2. **Register** in the `BinaryExtractor` class.

3. **Update schema** if new tables are needed in `schemas/binary.dbscheme`.

---

## Git Workflow

### Commit Convention

```bash
git commit -m "feat: add new extractor for XYZ

Detailed description of what changed and why."
```

### Branch Strategy

- `main` - stable, production-ready
- Feature branches for development
- All commits pass linting and tests before merge

---

## Debugging

### Agent Output Inspection

Enable verbose mode to see agent reasoning:

```bash
patchpoc --vuln v --patched p --verbose
```

### MCP Server Debugging

Run servers standalone with debug logging:

```bash
python -c "
import logging; logging.basicConfig(level=logging.DEBUG)
import mcp_servers.diff.server
"
```

### Docker Debugging

```bash
# Shell into preprocessor container
docker run --rm --platform linux/amd64 -it --entrypoint bash patchpoc-preprocessor

# Check IDA installation
docker run --rm --platform linux/amd64 patchpoc-preprocessor \
    python -c "import idapro; print(idapro.__version__)"

# Check CodeQL
docker run --rm --platform linux/amd64 patchpoc-preprocessor codeql version
```
