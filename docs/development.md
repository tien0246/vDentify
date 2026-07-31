# Development Guide

## Project Setup for Development

```bash
git clone https://github.com/your-org/vdentify.git
cd vdentify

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

Uses [Black](https://github.com/psf/black) (line-length=100, Python 3.12 target) over
`src/`, `mcp_servers/`, `preprocessor/`, `tools/`, and `tests/`. Ruff auto-fix is a
separate target, `make lint-fix`.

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
uv run pytest tests/test_models.py -v

# Run specific test
uv run pytest tests/test_models.py::TestCandidateFunction::test_valid -v
```

### Test Structure

`tests/` holds 42 modules and 654 Python tests (638 passing, 16 skipped). Fixtures live in
`tests/fixtures/`. The 16 skips are all in `test_benchmark_oracle.py`, which needs a local
toolchain that emits ELF with DWARF; they run on Linux and skip on macOS.

Coverage is organised by pipeline layer rather than by file:

| Area | Representative modules |
|------|------------------------|
| Schemas, configuration, LLM adapters | `test_models.py`, `test_config.py`, `test_llm_streaming.py` |
| Deterministic candidate and evidence builders | `test_deterministic_builders.py`, `test_codeql_builder.py`, `test_frontier_expansion.py`, `test_local_flow.py` |
| Candidate state machine and analysis loop | `test_candidate_pipeline.py`, `test_analysis_loop.py`, `test_crew.py`, `test_agents.py` |
| CLI and end-to-end wiring | `test_cli.py`, `test_integration.py`, `test_report_formatter.py` |
| MCP client and servers | `test_mcp_client.py`, `test_codeql_server.py` |
| Preprocessing, extractors, TRAP output | `test_preprocess_pipeline.py`, `test_preprocessing.py`, `test_trap_extractor.py`, `test_trap_writer.py`, `test_bindiff_pipeline.py`, `test_binexport_plugin.py`, `test_flirt.py`, `test_ql_pack_compile_contract.py`, `test_signature_catalog_tool.py` |
| Knowledge base and CWE taxonomy | `test_knowledge_loader.py`, `test_cwe_taxonomy.py` |
| Benchmark harness | `test_benchmark_*.py` (build, cli, dataset, diffmap, language, oracle, runner, scoring) |
| Structured runtime and TUI backend contract | `test_runtime_events.py`, `test_runtime_event_sink.py`, `test_structured_backend.py`, `test_tui_instrumentation.py`, `test_logging_bridge.py`, `test_telemetry_policy.py` |

Frontend tests live in `tui/test/`: 158 Bun tests across 20 files. Protocol and reducer
tests use representative NDJSON under `tui/test/fixtures/`; layout tests render 160×45,
110×30, 90×25, 70×22, and 50×16 terminals; interaction and clipboard tests cover focus,
selection, scroll, filters, and stop; `live-totals.test.ts` pins the run counters the
reducer maintains incrementally against a full scan of the state they summarise.

## Structured Runtime Development

### Event schema

`vdentify.runtime.events.EventEnvelope` is the only wire model. Keep its schema version,
event names, groups, categories, and statuses synchronized with `tui/src/protocol.ts`.
Messages and operation previews are intentionally bounded and stripped of terminal control
sequences. New event data must be JSON-serializable and must describe a generic capability
or piece of evidence, never a specific binary, product, advisory, function, crash, or filename.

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

`vdentify.schemas.models` imports nothing beyond Pydantic, so schema tests need no agent
or MCP setup. Note that `cvss_metrics` is required on `VulnerabilityFinding`: omit it and
the model raises for a missing field rather than for the constraint under test.

```python
import pytest

from vdentify.schemas.models import CVSS31Metrics, SeverityLevel, VulnerabilityFinding

VALID_METRICS = CVSS31Metrics(
    attack_vector="network",
    attack_complexity="low",
    privileges_required="none",
    user_interaction="none",
    scope="unchanged",
    confidentiality="high",
    integrity="high",
    availability="high",
)


def test_finding_cvss_range():
    """cvss_estimate must be 0.0-10.0."""
    with pytest.raises(ValueError, match="less than or equal to 10"):
        VulnerabilityFinding(
            function_name="test",
            function_address="0x1000",
            vulnerability_type="Buffer Overflow",
            cwe_id="CWE-120",
            root_cause="Missing bounds check on the copy length",
            severity=SeverityLevel.HIGH,
            cvss_estimate=11.0,  # Invalid
            cvss_metrics=VALID_METRICS,
            exploitability="Remote code execution",
            attack_vectors=["network"],
            confidence=0.9,
        )
```

---

## Architecture Decisions

### Lazy Imports for CrewAI

Every `crewai` import under `agents/` is deferred to runtime inside the factory functions,
with `TYPE_CHECKING` guards supplying the annotations. This keeps schema and CLI imports
cheap and keeps agent construction out of module import order.

```python
from __future__ import annotations
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent

def create_candidate_analyst(tools: list, max_iter: int, verbose: bool) -> "Agent":
    from crewai import Agent  # Deferred import
    return Agent(...)
```

The deferral is not a claim that vDentify runs without CrewAI: `crewai` and
`crewai-tools` are core dependencies, and `vdentify/config/compatible_llm.py` imports
`crewai.llms.providers.openai.completion` at module scope, so `vdentify.config` requires
CrewAI. Only `vdentify.schemas.models` is genuinely CrewAI-free — it imports nothing but
Pydantic and the standard library.

### Pydantic Over BAML

The old codebase used BAML for structured LLM outputs. The new architecture uses Pydantic models directly via CrewAI's `output_pydantic` task parameter:

```python
task = Task(
    description="...",
    agent=agent,
    output_pydantic=CandidateInvestigation,  # CrewAI validates output
)
```

### Query-Only MCP Servers

MCP servers never trigger computation. This ensures:
- Preprocessing is deterministic and cacheable
- MCP servers can be restarted without re-running analysis
- Multiple analysis runs can share the same preprocessed data

---

## Adding a New Agent

The three existing stages are described in [agents.md](agents.md). Their agent LLM keys are
`candidate_analyst`, `vuln_analysis`, and `report_writer`.

1. **Define the output schema** in `src/vdentify/schemas/models.py` and export it from
   `src/vdentify/schemas/__init__.py`:
   ```python
   class NewAgentResult(BaseModel):
       field_name: str = Field(description="...")
   ```

2. **Create the agent factory** in `agents/new_agent.py`. Existing factories take the
   iteration and verbosity settings explicitly and resolve their own LLM by agent key:
   ```python
   from __future__ import annotations
   from typing import TYPE_CHECKING

   if TYPE_CHECKING:
       from crewai import Agent

   from vdentify.config.llm_config import get_llm

   def create_new_agent(tools: list, max_iter: int, verbose: bool) -> "Agent":
       from crewai import Agent
       return Agent(
           role="New Agent Role",
           goal="What the agent accomplishes",
           backstory="Agent's expertise and background",
           tools=list(tools),
           llm=get_llm("new_agent"),
           max_iter=max_iter,
           verbose=verbose,
           allow_delegation=False,
       )
   ```

3. **Build the crew** in `agents/crew.py`. Each stage is its own
   `create_*_crew(...) -> tuple["Crew", "Task"]` factory that constructs its agent and
   tasks inline, calls `_agent_max_iterations()` / `_agent_verbose()` for the config
   values, narrows MCP tools with `_select_tools(tools, allowed_names)`, and returns the
   crew together with the task whose `output_pydantic` holds the result:
   ```python
   def create_new_crew(evidence: Any, mcp_tools: list) -> tuple["Crew", "Task"]:
       from crewai import Crew, Process, Task
       from vdentify.schemas.models import NewAgentResult

       agent = create_new_agent(
           _select_tools(mcp_tools, DEEP_ANALYSIS_TOOLS),
           max_iter=_agent_max_iterations(),
           verbose=_agent_verbose(),
       )
       task = Task(
           description="Detailed instructions...",
           expected_output="What the output should contain",
           agent=agent,
           output_pydantic=NewAgentResult,
       )
       crew = Crew(
           agents=[agent],
           tasks=[task],
           process=Process.sequential,
           verbose=False,
           task_callback=_task_completion_callback,
       )
       return crew, task
   ```
   Deterministic input is passed in by pre-setting a context task's `TaskOutput` rather
   than by letting the agent fetch it. Only the report stage keeps its task text in
   `agents/tasks/` (`create_report_writing_task`).

4. **Call the crew** from `agents/candidate_pipeline.py` (per-candidate stages) or
   `agents/analysis_loop.py` / `cli.py` (run-level stages).

5. **Document the per-agent model key** so it can be overridden:
   ```dotenv
   VDENTIFY_LLM_AGENT_MODELS={"new_agent":"gpt-4o"}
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

2. **Check the server is up.** FastMCP exposes a single streamable-http endpoint at
   `/mcp`; there is no per-tool HTTP route, so a `curl -X POST .../tools/<name>` call
   cannot work. The only plain-HTTP route is the readiness check registered with
   `@mcp.custom_route("/health")`:
   ```bash
   python mcp_servers/diff/server.py &
   curl http://localhost:8891/health
   ```
   The route returns 503 until the preprocessing artifacts it queries are present, so a
   503 means "running but not ready", not "not running".

3. **Exercise the tool through an MCP client.** The project's own client wraps CrewAI's
   `MCPServerAdapter` and connects to `<base_url>/mcp`:
   ```python
   from vdentify.tools.mcp import MCPConnection

   with MCPConnection(enabled_servers=("diff",)) as mcp:
       print(mcp.summary())  # lists every tool the server advertises
       tool = next(t for t in mcp.diff_tools if t.name == "new_tool")
       print(tool.run(param="value"))
   ```
   `MCPConnection` logs a warning and yields an empty tool list when the server is
   unreachable, so check `mcp.summary()` before indexing into the tools.

## Adding a New Extractor

1. **Create extractor** in `preprocessor/extractor/extractors/`. `BaseExtractor.__init__`
   takes `(db, trap, source_file, context)` and exposes the IDA collections (`functions`,
   `segments`, `instructions`, `names`, `strings`, `xrefs`, `imports`) plus the
   `eid`/`address_id`/`type_id` label helpers. Subclasses override `extract(self)`, which
   takes no arguments — all inputs come from the constructor and from `self.context`:
   ```python
   from .base import BaseExtractor

   class NewExtractor(BaseExtractor):
       def extract(self):
           for function in self.iter_functions():
               self.trap.write_tuple(
                   "relation_name",
                   self.trap.define_label(self.eid("new_thing", function.start_ea)),
                   self.context["file_id"],
               )
   ```
   `iter_functions()` yields fresh wrappers for the addresses already recorded in
   `self.context["function_addresses"]`, so extractors must not build their own function
   list.

2. **Export it** from `preprocessor/extractor/extractors/__init__.py` and add it to the
   extractor sequence in `BinaryExtractor.extract`
   (`preprocessor/extractor/binary_extractor.py`), constructed as
   `NewExtractor(db, trap, rel_path, self.context)`. Order matters: extractors that define
   entities the new one references must run first.

3. **Update schema** if new tables are needed in `schemas/binary.dbscheme` (repository
   root), and keep the QL library in step.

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
vdentify --vuln v --patched p --verbose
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
docker run --rm --platform linux/amd64 -it --entrypoint bash vdentify-preprocessor

# Check IDA installation
docker run --rm --platform linux/amd64 vdentify-preprocessor \
    python -c "import idapro; print(idapro.__version__)"

# Check CodeQL
docker run --rm --platform linux/amd64 vdentify-preprocessor codeql version
```
