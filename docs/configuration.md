# Configuration Guide

vDentify reads user configuration exclusively from `.env` in the current working
directory. There is no command-line flag to select a different file. It does not
search home directories, load YAML, merge provider-specific API-key variables,
or select a default LLM.

## Setup

```bash
cp .env.example .env
```

The following values are required and must be non-empty:

```dotenv
VDENTIFY_LLM_MODEL=deepseek-v4-pro
VDENTIFY_LLM_BASE_URL=https://opencode.ai/zen/go/v1
VDENTIFY_LLM_API_KEY=replace-with-your-key
```

`.env` is ignored by Git. Do not add credentials to `.env.example`, command
lines, Compose files, or committed documentation.

## Optional LLM Settings

```dotenv
VDENTIFY_LLM_TEMPERATURE=0.1
VDENTIFY_LLM_MAX_TOKENS=
VDENTIFY_LLM_REASONING_EFFORT=
VDENTIFY_LLM_STRUCTURED_OUTPUT_MODE=auto
VDENTIFY_LLM_API_FLAVOR=auto
VDENTIFY_LLM_STREAM=false
VDENTIFY_LLM_REQUEST_TIMEOUT_SECONDS=300
VDENTIFY_LLM_CONTEXT_WINDOW_TOKENS=0
VDENTIFY_LLM_AGENT_MODELS={}
VDENTIFY_LLM_AGENT_TEMPERATURES={}
```

Under the default `VDENTIFY_LLM_API_FLAVOR=auto`, model identifiers containing
`claude` use Anthropic's native Messages API and all others require an
OpenAI-compatible chat-completions endpoint; set the flavor explicitly to override
that inference. All model identifiers are passed through unchanged.
Per-agent maps use JSON objects keyed by agent name. The active analysis key is
`candidate_analyst`, shared by investigation and classification. Final report assembly
is deterministic and does not select an LLM model:

```dotenv
VDENTIFY_LLM_AGENT_MODELS={"candidate_analyst":"anthropic/claude-sonnet-4-20250514"}
VDENTIFY_LLM_AGENT_TEMPERATURES={"candidate_analyst":0.1}
```

An unrecognised key is silently ignored, because lookup happens when an agent
requests its model. `--model` on the command line overrides
`VDENTIFY_LLM_MODEL` and clears the per-agent map, so the whole run uses one
model.

`VDENTIFY_LLM_STRUCTURED_OUTPUT_MODE=auto` probes and caches endpoint support in
this order: `json_schema`, then `json_object`, then prompt-constrained JSON. Calls
that expose MCP tools do not use a response format; their final result is still
validated against the task's Pydantic model. Set an explicit mode only to work
around an endpoint that advertises a capability incorrectly.

`VDENTIFY_LLM_STREAM` never applies to a call that carries a response schema, whatever it
is set to. The OpenAI SDK's streaming helper re-parses the whole accumulated body after
every chunk with a partial JSON parser, so a reply that opens with a preamble, a markdown
fence, or a leaked reasoning block dies on its first content chunk — and it dies as a bare
`ValueError` from the parser rather than a validation error, naming no field, discarding
the body, and looking exactly like a transport fault. A structured reply cannot be
consumed incrementally anyway, so it is requested whole; tool loops and free-text replies
still stream.

A structured-output capability probe that comes back with something other than a JSON
object reports the mode as unsupported rather than raising. The caller owns a fallback
chain — `json_schema`, then `json_object`, then prompt-constrained JSON — and raising
discarded it and ended the run: one case died on "Endpoint accepted json_schema but
returned invalid object JSON" while the same model, artifacts and code produced a
finding on the runs either side of it. A rejected mode and a transport error already
answer this way, and an empty reply is read as acceptance, so an unusable reply is not
the one outcome that is fatal.

Reasoning text is captured out of the reply and written to the audit, under either field
name an OpenAI-compatible endpoint uses: DeepSeek's own API names it
`reasoning_content`, while OpenRouter normalizes the same text to `reasoning`. Both
arrive as extras on the SDK's typed message model. Reading only the first name left
`reasoning: null` on every call of a run against a reasoning model whose text was present
on every response, so both are read. CrewAI itself extracts neither on the
chat-completions path — its reasoning support is for the OpenAI Responses API — so this
is the only place it is recorded. Token counts are separate and already handled:
`LLM._usage_to_dict` flattens `prompt_tokens_details.cached_tokens` and
`completion_tokens_details.reasoning_tokens` into the flat keys the pipeline reads. A
model that returns reasoning text while reporting `reasoning_tokens: 0` is billing it as
completion tokens, which is a property of the endpoint and not a gap in the record.

A streamed reply carries no `choices`, so reading one as a response recorded nothing and
still reported success. Reasoning arrives one delta at a time and is complete only when
iteration ends, so a stream is passed through an accumulator that publishes the joined
text once, when the caller has the whole answer. Absence of `choices` is what identifies
a stream: being an iterator is not enough, because a stand-in answers every attribute
truthily and a mocked completion would then be read as a stream.

A structured response that arrives wrapped in prose — a preamble, a markdown fence, a
leaked reasoning block — is read out rather than re-requested. Streaming validates the
whole accumulated text, so one line before the object fails a response that is otherwise
complete and correct, and the same prompt reproduces the same preamble on every retry.
`_salvage_structured_output` extracts the first brace-balanced object (respecting string
literals) and validates it against the same model, so nothing that fails the schema is
admitted. Only when no object can be recovered does the call fall back to
`VDENTIFY_LLM_TRUNCATED_RESPONSE_RETRIES`.

Native Claude uses CrewAI's Anthropic structured-output implementation instead of
`VDENTIFY_LLM_STRUCTURED_OUTPUT_MODE`. The configured base URL must expose the
Anthropic Messages API, not an OpenAI-compatible proxy route.

`VDENTIFY_LLM_API_FLAVOR` (default `auto`; `auto` | `anthropic` | `openai`) states
which wire protocol the endpoint speaks. Under `auto` it is inferred from the model
identifier — anything containing `claude` takes the native Anthropic path — which is
only a heuristic. Set it explicitly whenever a gateway serves a Claude model over an
OpenAI-compatible route, because inference otherwise selects the native adapter for
an endpoint that never exposed the Messages API.

Prefer `openai` when the endpoint offers both. The two paths do not have equal
structured-output guarantees: the OpenAI-compatible adapter negotiates real
`json_schema` mode, so the schema is enforced, while CrewAI's Anthropic provider
requests structured output as a *non-strict* tool call and nothing enforces required
fields. A measured run on the native path had every candidate fail
`CandidateInvestigation` validation on omitted required fields (`analyses`,
`evidence_requests[].role`) and produced zero hypotheses; the same model on the
OpenAI-compatible route is constrained by the schema. The native path also did not
populate audit token usage, which breaks per-run cost attribution.

`VDENTIFY_LLM_REQUEST_TIMEOUT_SECONDS` (default `300`, `0` waits indefinitely) is
the per-request HTTP timeout, applied to both adapters. Retries multiply it, so the
worst case for one call is `timeout * (1 + retries)` — raising it makes the pipeline
slower to notice a hang, not merely more patient. The default is sized against
measured latency over 171 calls of a reasoning model at high effort: median 27s, p99
125s, slowest 155s.

`VDENTIFY_LLM_STREAM` decides what that timeout measures, so the two settings have
to be chosen together. With streaming the timeout bounds the gap between chunks;
without it the timeout bounds the whole exchange.

Prefer streaming whenever the endpoint is reached through a reverse proxy. A proxy
enforces its own response read timeout, and that timeout is often shorter than a slow
reasoning completion: Cloudflare returns `HTTP 524 origin_response_timeout` after
120s, while completions in this pipeline reach ~155s. A non-streaming call that
exceeds the proxy's window fails regardless of how generous the client timeout is,
because the proxy — not the client — gives up. Streaming keeps bytes flowing and the
window never elapses.

The cost is that streaming cannot bound total time: a stream that stays open with
keep-alive traffic and never completes looks the same as a slow model. Reach for a
non-streaming call only against an endpoint you connect to directly, where bounding
the whole exchange is both possible and useful.

`VDENTIFY_LLM_CONTEXT_WINDOW_TOKENS` (default `0`, `ge=0`) is the endpoint's real
context window in tokens. `0` lets the compatible adapter infer it from the model identifier,
which a gateway alias defeats — one alias resolved to 890,439 tokens against a
gateway that refused a 261,781-token prompt.

State it, because this number drives the adapter's controlled compaction before a
request is sent. Agents set `respect_context_window=False`; CrewAI's executor does not
run a second summarization pass that could discard exact addresses, storage keys, or
operands. An over-estimate can still let an oversized request reach the endpoint.

Overflow detection reads the structured `code` field of the error body, not its
message text, because gateways localize the prose. CrewAI's own matcher is a list
of English phrases containing `context_length_exceeded` but not
`context_too_large`, so a localized overflow was invisible to it; the adapter
normalizes the structured error consistently for audit and failure handling.

Budget `VDENTIFY_LLM_MAX_TOKENS` against this window rather than against the
model's advertised maximum. The reserved output counts toward the limit, so a
generous reservation is subtracted from the prompt budget on every call: 128000
reserved 15.9x the largest completion ever measured in this pipeline (8074
tokens) while removing 128000 tokens of usable context.

## Analysis Settings

```dotenv
VDENTIFY_AGENT_MAX_ITERATIONS=10
VDENTIFY_AGENT_VERBOSE=true
VDENTIFY_CANDIDATE_FUNCTION_COUNT=10
VDENTIFY_CANDIDATE_CONCURRENCY=5
VDENTIFY_DETERMINISTIC_SEED_MIN_CONFIDENCE=0.2
VDENTIFY_EXPAND_FRONTIER_DEPTH=0
VDENTIFY_EXPAND_MAX_NEW_FUNCTIONS=15
VDENTIFY_LOG_LEVEL=INFO
```

These are the `.env.example` values, which are not always the `AppConfig`
defaults used when a variable is absent or empty:

| Variable | `.env.example` | Code default | Constraint |
|----------|----------------|--------------|------------|
| `VDENTIFY_AGENT_MAX_ITERATIONS` | `10` | `10` | `ge=0` |
| `VDENTIFY_AGENT_VERBOSE` | `true` | `true` | — |
| `VDENTIFY_CANDIDATE_FUNCTION_COUNT` | `10` | `10` | `gt=0` |
| `VDENTIFY_CANDIDATE_CONCURRENCY` | `5` | `1` | `gt=0` |
| `VDENTIFY_DETERMINISTIC_SEED_MIN_CONFIDENCE` | `0.2` | `0.2` | `0.0`–`1.0` |
| `VDENTIFY_EXPAND_FRONTIER_DEPTH` | `0` | `0` | `ge=0` |
| `VDENTIFY_EXPAND_MAX_NEW_FUNCTIONS` | `15` | `15` | `gt=0` |
| `VDENTIFY_LOG_LEVEL` | `INFO` | `INFO` | — |

`VDENTIFY_AGENT_MAX_ITERATIONS` bounds the tool-calling turns of one crew
kickoff. It is the **only** loop budget: the candidate analyst gathers evidence and
produces its answer within it, and there is no separate tool-call cap layered on top.
Raise it when candidates legitimately end on a forced answer.

`0` means unbounded and is the setting to avoid: every turn resends the accumulated
tool transcript, so prompt cost grows quadratically in the turn count. An unbounded run
over nine candidates was measured at 9.7M prompt tokens across 217 turns, most of them
re-fetching code slices the agent had already read.

Iteration count is not the whole bound, though, and raising it is not how you bound
context. Each tool caps its own output — paging, hunk limits, memory-read caps, and
index-first call arguments — because one call returning 700 KB breaks a context however
few calls were made.

## Benchmark Settings

```dotenv
VDENTIFY_BENCHMARK_CONCURRENCY=4
VDENTIFY_BENCHMARK_MCP_BASE_PORT=18891
VDENTIFY_BENCHMARK_CASE_MEMORY_MB=0
```

`VDENTIFY_BENCHMARK_CONCURRENCY` (default `1`, `gt=0`) is how many benchmark
cases run at once. `VDENTIFY_BENCHMARK_MCP_BASE_PORT` (default `18891`, must be
`1024`–`65534`) is the first host port of the isolated MCP port range. Each
concurrent slot takes two consecutive ports (diff, then BinQL), so the runner
reserves `base_port` through `base_port + 2 × jobs - 1` and refuses to start if
any of them is already bound or the range leaves the valid port space.

`VDENTIFY_BENCHMARK_CASE_MEMORY_MB` (default `0`, `ge=0`) is one lane's
preprocessing container memory in MiB. `0` divides host memory across lanes
(`host x 0.90 / lanes`). CodeQL is given the same budget, not a fraction of it:
IDA export finishes before the CodeQL build starts, so the two never hold memory
at once, and halving would cap CodeQL at 3 GiB inside a 6 GiB container.

A lane below 4096 MiB is refused, since neither IDA export nor a CodeQL build
completes below that. Because derivation divides by lane count, raising
concurrency alone can cross that floor and fail the run before any case starts —
on a 94 GiB host, 16 lanes derive 5414 MiB. State the budget instead once peak
usage is known: 16 lanes at 6144 MiB each is `CONCURRENCY=16` plus
`CASE_MEMORY_MB=6144`.

Lane budgets are container *limits*, not reservations, so `lanes x per-lane` may
exceed host memory and is not refused. It holds only while lanes do not peak
together. Each lane also runs two MCP server containers outside this budget — the
BinQL server holds a CodeQL database and can reach several GiB — so leave
headroom beyond the arithmetic.

## MCP Settings

```dotenv
VDENTIFY_MCP_DIFF_SERVER_URL=http://localhost:8891
VDENTIFY_MCP_BINQL_SERVER_URL=http://localhost:8892
```

The CLI runs on the host and connects to the published MCP ports. Docker
Compose does not receive or override LLM configuration.

## Validation

Startup fails when `.env` is absent or any required LLM setting is empty.
Values exported by the parent shell do not override LLM values read from the
file. `load_llm_config(Path("alternative.env"))` may be used by tests or
embedded callers that provide an explicit file.

## CodeQL preprocessing memory

`preprocessor/pipeline/codeql_builder.py` sizes CodeQL from the container's own cgroup
limit rather than the host, so raising Docker Desktop's memory is what actually raises
the budget. TRAP import is the peak of the run and the last step — extraction has
finished by then, so `CODEQL_MEMORY_FRACTION` is `0.80`, leaving a fifth for the JVM's
off-heap use because `--ram` budgets the heap rather than the process.

A `Dataset import ... failed with code 99` / `CodeQL is out of memory` failure means the
budget was too small for the binary pair. Give Docker more memory first; the container
limit is the ceiling everything else is derived from. `VDENTIFY_CODEQL_RAM_MB` and
`VDENTIFY_CODEQL_DISK_CACHE_MB` override the derived values when the limit cannot move.

The benchmark runner starts the configured `VDENTIFY_BENCHMARK_CONCURRENCY`, bounded only
by the number of selected cases. The preprocessing container and CodeQL each receive the
full `VDENTIFY_BENCHMARK_CASE_MEMORY_MB` ceiling because they run sequentially. Once
preprocessing exits, each MCP container receives half of that ceiling, so the two MCP
containers together have the same maximum footprint as preprocessing. Docker memory
limits are ceilings rather than reservations; operators may deliberately overcommit
their sum when measured workloads remain below those ceilings.
