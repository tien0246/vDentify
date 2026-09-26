"""Portable CrewAI adapters for the chat-completion APIs vDentify talks to.

Holds the OpenAI-compatible adapter, the native-Anthropic adapter, and the
structured-output salvage both share. The salvage is provider-agnostic — it reads
a pydantic ``ValidationError``, not a wire format — so keeping one copy is what
stops one provider recovering a fenced answer while the other dies on it.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import time
from collections.abc import Iterator
from contextvars import ContextVar
from enum import StrEnum
from threading import Lock
from typing import Any

from crewai.llms.providers.anthropic.completion import AnthropicCompletion
from crewai.llms.providers.openai.completion import OpenAICompletion
from crewai.utilities.types import LLMMessage
from openai import APIConnectionError, APIStatusError, APITimeoutError
from pydantic import TypeAdapter, ValidationError

logger = logging.getLogger(__name__)


class StructuredOutputMode(StrEnum):
    """Structured-output contract offered by an OpenAI-compatible endpoint."""

    AUTO = "auto"
    JSON_SCHEMA = "json_schema"
    JSON_OBJECT = "json_object"
    PROMPT = "prompt"


_CAPABILITY_CACHE: dict[tuple[str, str], StructuredOutputMode] = {}
_CAPABILITY_LOCK = Lock()
_JSON_OBJECT_REQUEST: ContextVar[bool] = ContextVar(
    "vdentify_json_object_request",
    default=False,
)
_LAST_REASONING: ContextVar[str | None] = ContextVar(
    "vdentify_last_reasoning",
    default=None,
)
_REASONING_CAPTURE_FLAG = "_vdentify_reasoning_capture"

#: Estimate recorded for the request currently in flight, so the reply's own
#: usage figure can be compared against it.
_PENDING_ESTIMATE: ContextVar[int] = ContextVar(
    "vdentify_pending_estimate",
    default=0,
)

_CALIBRATION_LOCK = Lock()

#: Correction factor and sample count per model. Models tokenize differently and
#: gateways bill them differently, so one shared factor let a ratio learned from
#: one model decide when another model's history was too large — a correction
#: applied to a measurement it was never taken from.
_CALIBRATION: dict[str, dict[str, float]] = {}

#: Weight given to each new observation. Low enough that one unusual request
#: cannot move the factor far, high enough that a genuine shift is followed
#: within a handful of calls.
_CALIBRATION_WEIGHT = 0.25

#: Bounds on the correction. A factor outside these is not a miscalibration but
#: a broken measurement, and applying it would be worse than applying none.
#:
#: The lower bound is deliberately far from 1. A first attempt at 0.1 rejected
#: every observation this endpoint offered and so learned nothing: a request the
#: local count put at 247,779 tokens was billed as 69,612, and one it put at
#: 194,043 was billed as 60,202. Whatever the local count is measuring, it is not
#: what the meter charges for, and a bound tight enough to call those readings
#: broken is a bound that discards the only ground truth available.
_CALIBRATION_BOUNDS = (0.02, 2.0)


def record_prompt_usage(reported_prompt_tokens: int, model: str) -> None:
    """Teach the estimator what the endpoint actually billed for a request.

    Counting tokens locally answers a different question than the endpoint does.
    Measured against this gateway, a request estimated at 194,043 tokens was
    billed as 60,202, and one estimated at 180,870 was billed as 48,228 — over
    three times out. An estimate that wrong does not merely mispredict: it fires
    compaction on histories that were never close to the window, and compaction
    discards evidence.

    Nothing here models why the two counts differ. The endpoint reports what it
    charged, that number is the ground truth the threshold cares about, and the
    ratio between it and the local estimate is carried forward.

    A reply produced while compacting is not a reply to the pending request. The
    summarizer runs on this same adapter, so its usage arrived here while the
    outer request's estimate was still the one on record, and the ratio taken was
    the summary's size over the outer request's: an estimate of 200,000 met by a
    7,000-token summary reads as a scale of 0.035, and every later request is
    then judged about twenty-eight times too small. The measurement is discarded
    rather than attributed, because nothing here knows what the summarizer's own
    request was estimated at.
    """
    if _SUMMARIZING.get():
        return
    pending = _PENDING_ESTIMATE.get()
    _PENDING_ESTIMATE.set(0)
    if pending <= 0 or reported_prompt_tokens <= 0:
        return
    observed = reported_prompt_tokens / pending
    low, high = _CALIBRATION_BOUNDS
    if not low <= observed <= high:
        return
    with _CALIBRATION_LOCK:
        entry = _CALIBRATION.setdefault(model, {"scale": 1.0, "samples": 0.0})
        if entry["samples"]:
            entry["scale"] = (
                entry["scale"] * (1 - _CALIBRATION_WEIGHT)
                + observed * _CALIBRATION_WEIGHT
            )
        else:
            entry["scale"] = observed
        entry["samples"] += 1


def calibration_state(model: str) -> tuple[float, int]:
    """Return one model's correction factor and how many replies informed it."""
    with _CALIBRATION_LOCK:
        entry = _CALIBRATION.get(model)
        if entry is None:
            return 1.0, 0
        return entry["scale"], int(entry["samples"])


def reset_calibration() -> None:
    """Forget observed usage. For tests, which must not inherit each other's."""
    with _CALIBRATION_LOCK:
        _CALIBRATION.clear()
    _PENDING_ESTIMATE.set(0)


def take_last_reasoning() -> str | None:
    """Return the reasoning text of the call just completed, and forget it.

    Reading clears the slot so a later call whose endpoint returned no reasoning
    cannot inherit the previous one's trace and record it as its own.
    """
    value = _LAST_REASONING.get()
    _LAST_REASONING.set(None)
    return value


#: Field names an OpenAI-compatible endpoint carries reasoning text under.
#: DeepSeek's own API names it ``reasoning_content``; OpenRouter normalizes the same
#: text to ``reasoning``. Both arrive as extras on the SDK's typed message model,
#: which keeps them reachable by attribute, so reading only the first is what left
#: the audit with ``reasoning: null`` for every call of a run whose reasoning text
#: was present the whole time.
_REASONING_FIELDS = ("reasoning_content", "reasoning")


def _reasoning_text(holder: Any) -> str | None:
    """Return the reasoning text a message or a streamed delta carries."""
    for field in _REASONING_FIELDS:
        value = getattr(holder, field, None)
        if value:
            return str(value)
    return None


class _ReasoningStream:
    """Pass a streamed response through while accumulating its reasoning text.

    A stream object carries no ``choices``, so the capture below read nothing from
    one and recorded no reasoning for a streamed call at all -- silently, because
    observation must not fail the request it observes. Reasoning arrives one delta
    at a time and is complete only when iteration ends, which is also when the
    caller holds the whole answer, so that is when the joined text is published.
    Publishing happens once: ``take_last_reasoning`` clears the slot on read, and
    a second publish would put a consumed trace back for the next call to claim.
    """

    def __init__(self, stream: Any) -> None:
        self._stream = stream
        self._parts: list[str] = []
        self._published = False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)

    def __iter__(self) -> Any:
        for chunk in self._stream:
            self._collect(chunk)
            yield chunk
        self._publish()

    async def __aiter__(self) -> Any:
        async for chunk in self._stream:
            self._collect(chunk)
            yield chunk
        self._publish()

    def __enter__(self) -> Any:
        self._stream.__enter__()
        return self

    def __exit__(self, *details: object) -> Any:
        self._publish()
        return self._stream.__exit__(*details)

    async def __aenter__(self) -> Any:
        await self._stream.__aenter__()
        return self

    async def __aexit__(self, *details: object) -> Any:
        self._publish()
        return await self._stream.__aexit__(*details)

    def _collect(self, chunk: Any) -> None:
        # Observation must never be able to fail the request it observes.
        try:
            choices = getattr(chunk, "choices", None) or []
            delta = getattr(choices[0], "delta", None) if choices else None
            text = _reasoning_text(delta) if delta is not None else None
            if text:
                self._parts.append(text)
        except Exception:
            logger.debug("Could not capture streamed reasoning", exc_info=True)

    def _publish(self) -> None:
        if self._published:
            return
        self._published = True
        _LAST_REASONING.set("".join(self._parts) or None)


def attach_reasoning_capture(client: Any) -> None:
    """Record the reasoning text a chat completion carries, when it carries one.

    Endpoints differ on whether reasoning is observable: some bill reasoning
    tokens and return only the answer, while others return the text beside it.
    CrewAI reads the answer alone, so on an endpoint of the second kind the audit
    still held no trace of the work that produced most of the response. Capturing
    here keeps that difference a property of the endpoint rather than a gap in
    the record.
    """
    completions = client.chat.completions
    # Compare against True rather than testing truthiness: a stand-in client
    # answers every attribute with a truthy object, which reads as "already
    # attached" and silently leaves the capture off.
    if getattr(completions.create, _REASONING_CAPTURE_FLAG, False) is True:
        return
    inner = completions.create

    def record(response: Any, model: str) -> Any:
        # Observation must never be able to fail the request it observes.
        try:
            choices = getattr(response, "choices", None) or []
            message = getattr(choices[0], "message", None) if choices else None
            _LAST_REASONING.set(_reasoning_text(message))
        except Exception:
            logger.debug("Could not capture reasoning content", exc_info=True)
            _LAST_REASONING.set(None)
        try:
            usage = getattr(response, "usage", None)
            reported = getattr(usage, "prompt_tokens", None)
            if isinstance(reported, int):
                record_prompt_usage(reported, model)
        except Exception:
            logger.debug("Could not capture prompt usage", exc_info=True)
        return response

    def observe(result: Any, model: str) -> Any:
        # A stream holds neither choices nor usage until it has been consumed, so
        # reading one as a response records nothing and still reports success.
        # Absence of ``choices`` is what identifies it, and being an iterator alone
        # is not: a stand-in answers every attribute with a truthy object, so a
        # mocked completion reads as a stream and its reasoning is never recorded.
        try:
            streaming = not hasattr(result, "choices") and (
                hasattr(result, "__next__") or hasattr(result, "__anext__")
            )
        except Exception:
            # Reading the shape is already observation, and a response whose own
            # attribute access raises must still reach the caller unchanged.
            logger.debug("Could not classify the response shape", exc_info=True)
            streaming = False
        if streaming:
            return _ReasoningStream(result)
        return record(result, model)

    def create(*args: Any, **kwargs: Any) -> Any:
        # The request states which model it is for, and the correction is kept
        # per model. Taken from the reply instead, a gateway that renames or
        # substitutes the model would file the measurement under a name the
        # compaction check never looks up.
        model = str(kwargs.get("model") or "")
        result = inner(*args, **kwargs)
        # An async client returns an awaitable, and reading it as a response
        # would capture nothing while still reporting success.
        if inspect.isawaitable(result):

            async def awaited() -> Any:
                return observe(await result, model)

            return awaited()
        return observe(result, model)

    setattr(create, _REASONING_CAPTURE_FLAG, True)
    completions.create = create


_CONTEXT_OVERFLOW_CODES = frozenset({
    "context_length_exceeded",
    "context_too_large",
    "string_above_max_length",
})
"""Machine-readable codes meaning the request did not fit the model's window.

Gateways disagree on the prose and localize it, so matching the message text is
unreliable: CrewAI's own English phrase list does not contain this gateway's
``context_too_large`` and never sees its Chinese message, which turned a
recoverable overflow into a lost run. The ``code`` field is part of the API
contract, so it is what this reads.
"""


def _context_overflow_code(error: APIStatusError) -> str:
    """Return the gateway's context-overflow code, or ``""`` for other errors.

    The error body is provider-shaped rather than typed — the OpenAI SDK exposes
    it as an already-decoded object of unspecified shape. That is the unavoidable
    external boundary where a tolerant read is warranted rather than an explicit
    contract; every branch here narrows the shape before indexing it.
    """
    body = getattr(error, "body", None)
    if not isinstance(body, dict):
        return ""
    detail = body.get("error")
    if not isinstance(detail, dict):
        return ""
    for field in ("code", "type"):
        value = detail.get(field)
        if isinstance(value, str) and value in _CONTEXT_OVERFLOW_CODES:
            return value
    return ""


def _as_context_length_error(error: APIStatusError) -> Exception | None:
    """Translate a context overflow into the exception CrewAI acts on.

    ``CrewAgentExecutor`` summarizes and continues when it sees
    ``LLMContextLengthExceededError`` and otherwise re-raises, so an untranslated
    overflow loses the whole run. Raising the library's own typed exception is the
    documented contract — the OpenAI provider does the same thing for the errors
    its phrase list happens to match.
    """
    from crewai.utilities.exceptions.context_window_exceeding_exception import (
        LLMContextLengthExceededError,
    )

    code = _context_overflow_code(error)
    if not code:
        return None
    logger.warning(
        "Endpoint rejected the request as too large (%s); handing it to CrewAI "
        "to summarize and retry",
        code,
    )
    return LLMContextLengthExceededError(str(error))


#: Set while CrewAI's summarizer is running. Summarization issues its own model
#: calls through this adapter, and measuring those against the window again would
#: compact the compaction — at best a wasted pass, at worst unbounded recursion.
_SUMMARIZING: ContextVar[bool] = ContextVar(
    "vdentify_summarizing",
    default=False,
)

#: Recent turns kept verbatim, never handed to the summarizer.
#:
#: CrewAI's summarizer replaces every non-system message with one prose summary.
#: For a stage whose evidence is instruction addresses, microcode operands and
#: def-use pairs, that is the wrong thing to lose: a summary reading "examined
#: sub_11CE0" does not carry ``0x00012145``. A measured run compacted 326,119
#: tokens down to 7,743 thirteen times, and the agent answered each erasure by
#: fetching the same evidence again — 895 tool calls over 25 distinct
#: signatures, ``get_microcode_slice(before, sub_11CE0)`` alone 227 times, and
#: 168 step executions that never produced a hypothesis. Prose is an adequate
#: record of what was already concluded and a poor one of what is still being
#: worked on, so the recent turns are exempt from it.
COMPACTION_PRESERVED_TAIL = 8

#: Fraction of the window the summarizer may fill with one chunk.
#:
#: ``_split_messages_into_chunks`` sizes chunks by the full window and then wraps
#: each one in a system prompt and an instruction, so a full chunk exceeds the
#: window it was measured against. Three compaction calls in one run were refused
#: for ``context_too_large`` that way — the compaction meant to prevent an
#: overflow overflowing itself. Leaving half the window for the wrapper and the
#: reply keeps the summarization request inside the same bound as any other.
SUMMARIZATION_WINDOW_RATIO = 0.5

#: Characters per token when no tokenizer is available. CrewAI's own summarizer
#: uses this ratio for the same purpose, so an estimate made here is measured on
#: the same scale as the chunking that acts on it.
_CHARS_PER_TOKEN = 4


def _estimated_request_tokens(
    messages: Any,
    tools: list[dict[str, Any]] | None,
    model: str,
) -> int:
    """Estimate what the endpoint will bill this request as prompt tokens.

    Tools are counted with the messages because their schemas are serialized into
    the same prompt; on this stage they are a large fixed cost that an estimate
    over messages alone would omit.

    A tokenizer is preferred and a character ratio is the fallback. Neither is
    exact, and the decision this feeds is a threshold comparison rather than a
    budget, so an approximate count is sufficient: the case being caught is a
    prompt well past the window, not one a few tokens over.
    """
    payload: list[Any] = [messages] if isinstance(messages, str) else list(messages or [])
    if tools:
        payload.extend(tools)
    try:
        text = json.dumps(payload, default=str)
    except (TypeError, ValueError):
        text = str(payload)
    try:
        from litellm import token_counter

        return int(token_counter(model=model, text=text))
    except Exception:
        # Any tokenizer failure — unknown gateway alias, missing encoding, an
        # import that is not present — leaves the character ratio, which is the
        # same approximation CrewAI falls back to.
        return len(text) // _CHARS_PER_TOKEN


def _split_at_preserved_tail(messages: list[Any]) -> tuple[list[Any], list[Any]]:
    """Split a history into the part that may be summarized and the part kept.

    System messages stay with the summarizable part because that is where
    CrewAI's summarizer expects them and it preserves them itself; splitting
    them off would drop the role, the task contract and the selected proof
    procedure from the compacted result.

    The split is taken over non-system turns only. CrewAI's summarizer skips
    system messages entirely and returns untouched when it is handed nothing
    else, so counting them toward the tail can put the only summarizable turn on
    the protected side: a two-message history split into a system message to
    compact and a 190,000-token user turn to keep, which summarized nothing and
    left the request exactly as large as it was. The system messages travel with
    the older half because that is where the summarizer expects to find and
    preserve them.

    The tail never takes more than half the non-system turns. Protecting the
    working set must not become a reason to compact nothing: a short history
    whose few turns are individually enormous is exactly the case that has to be
    reduced, and a fixed tail longer than the history would exempt it.
    """
    system = [message for message in messages if _role_of(message) == "system"]
    body = [message for message in messages if _role_of(message) != "system"]
    tail = min(COMPACTION_PRESERVED_TAIL, len(body) // 2)
    cut = len(body) - tail
    if cut <= 0:
        return [], list(messages)
    return system + list(body[:cut]), list(body[cut:])


def _role_of(message: Any) -> str:
    """Return a message's role, or ``""`` for a shape that carries none."""
    if isinstance(message, dict):
        role = message.get("role")
        return role if isinstance(role, str) else ""
    return ""


def _is_transport_failure(error: BaseException) -> bool:
    """Whether a transport failure reached us through the provider's own wrapper.

    ``APIConnectionError`` -- which ``APITimeoutError`` subclasses -- is what the
    retry below was written against, but CrewAI's OpenAI provider catches it and
    re-raises a builtin ``ConnectionError``, so that exception never arrives and
    the retry never runs. Measured over one benchmark run: 14 of 84 candidates
    ended as ``agent_error`` on a request timeout with not one retry logged.

    The wrapper keeps the original on ``__cause__``, so the two are told apart
    there. A bare ``ConnectionError`` raised by something else stays fatal:
    retrying a failure whose origin we cannot see spends the budget blind.
    """
    if isinstance(error, (APIConnectionError, APITimeoutError)):
        return True
    return isinstance(error, ConnectionError) and isinstance(
        error.__cause__, (APIConnectionError, APITimeoutError),
    )


def _is_transient_status(error: APIStatusError) -> bool:
    """Return whether the endpoint reported a condition that retrying can clear.

    ``APIConnectionError`` and ``APITimeoutError`` cover a transport that never
    delivered a response. They do not cover a response that arrived carrying a
    server-side failure, which the SDK raises as ``APIStatusError`` and this
    adapter re-raised — so one gateway timeout ended a candidate that had rounds
    and budget left. A single benchmark run lost six of ten cases that way, to
    221 read timeouts and 45 bad-gateway and gateway-timeout responses.

    The test is the HTTP status class, not a provider's error vocabulary: 5xx is
    defined as a server-side condition the client may retry, and 429 asks the
    client to retry later. Client errors stay fatal — repeating a request the
    endpoint already rejected as malformed, unauthorized, or unaffordable only
    spends the retry budget on the same answer. Context overflow is a 400 and is
    translated before this is consulted.
    """
    status = getattr(error, "status_code", None)
    if not isinstance(status, int):
        return False
    if status >= 500 or status in {408, 429}:
        return True

    # Some compatible gateways deliver an upstream availability failure with a
    # 4xx status even though their structured error contract explicitly marks it
    # unavailable. Read that machine field rather than localized prose. Other
    # client errors remain fatal, including malformed requests and quota errors.
    body = getattr(error, "body", None)
    detail = body.get("error") if isinstance(body, dict) else None
    if not isinstance(detail, dict):
        return False
    return any(
        isinstance(detail.get(field), str)
        and detail[field].endswith("_unavailable")
        for field in ("code", "type")
    )


def is_endpoint_failure(error: BaseException) -> bool:
    """Return whether an error is the endpoint failing, not the model answering.

    By the time one reaches a caller the retries above have been spent on it, so
    the request was not answered at all: no output exists to judge the agent by.
    Claude identifiers run on the Anthropic SDK, whose errors are its own types
    rather than subclasses of the OpenAI ones; a 504 from that client read as an
    agent output error until both were checked here.
    """
    import anthropic

    anthropic_transport = (anthropic.APIConnectionError, anthropic.APITimeoutError)
    if _is_transport_failure(error) or isinstance(error, anthropic_transport):
        return True
    if isinstance(error, ConnectionError) and isinstance(error.__cause__, anthropic_transport):
        return True
    if isinstance(error, APIStatusError):
        return _is_transient_status(error)
    if isinstance(error, anthropic.APIStatusError):
        return error.status_code >= 500 or error.status_code in {408, 429}
    return False


def _is_unparseable_json(error: ValidationError) -> bool:
    """Return whether structured output failed because it was not valid JSON.

    Distinct from a schema mismatch: the response never parsed, so nothing about
    the model's reasoning was rejected and re-requesting it is not re-litigating a
    judgement. Retrying is worthwhile because the endpoint applies a response
    format only to calls that expose no tools, so a tool-using agent's final
    answer is merely prompt-constrained — and a gateway that does not truly honour
    ``json_schema`` lets prose through. All three shapes observed from one
    reasoning model over such a gateway are the same pydantic ``json_invalid``
    error and all three are transient under retry:

    - ``EOF while parsing a value at line 1 column 0`` — empty content,
    - ``expected value at line 1 column 1`` — a preamble or markdown fence,
    - ``expected ':' at line 40 column 18`` — malformed mid-structure.

    A schema mismatch reports a per-field type such as ``missing`` instead, and is
    deliberately excluded: repeating that request would just spend the retry
    budget on the same wrong answer.
    """
    return any(
        detail["type"] == "json_invalid"
        for detail in error.errors(include_url=False)
    )


def _json_objects(text: str) -> Iterator[str]:
    """Yield each brace-balanced object in ``text``, ignoring braces in strings.

    Every top-level object is offered, not just the first: a leaked reasoning
    block can hold braces of its own, and the answer is then the second object
    rather than the first.
    """
    start = -1
    depth = 0
    in_string = False
    escaped = False
    for index, character in enumerate(text):
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character == "{":
            if depth == 0:
                start = index
            depth += 1
        elif character == "}" and depth:
            depth -= 1
            if depth == 0:
                yield text[start : index + 1]


def _salvage_structured_output(
    error: ValidationError,
    response_model: type[Any] | None,
) -> Any | None:
    """Recover an object the model wrapped in prose or a markdown fence.

    Streaming structured output is validated by parsing the whole accumulated
    text, so one line of preamble fails the call even though the object itself
    is complete and correct. Re-requesting cannot help — the same prompt
    produces the same preamble, which is how a single candidate burned its
    entire retry budget three times over. The answer is already in hand, so it
    is read out rather than asked for again.

    ``input`` on a pydantic error detail is deliberately untyped, which is the
    external boundary this narrows: only a string carries a response to
    salvage.
    """
    if response_model is None:
        return None
    for detail in error.errors(include_url=False):
        if detail["type"] != "json_invalid":
            continue
        raw = detail.get("input")
        if not isinstance(raw, str):
            continue
        for candidate in _json_objects(raw):
            if candidate == raw.strip():
                continue
            try:
                salvaged = response_model.model_validate_json(candidate)
            except ValidationError:
                continue
            logger.warning(
                "Structured response carried %d extra character(s) around the "
                "object; read the object out instead of re-requesting it",
                len(raw) - len(candidate),
            )
            return salvaged
    return None


class CompatibleCompletion(OpenAICompletion):
    """Negotiate structured output without coupling behavior to a provider name.

    CrewAI passes a task's response model during every ReAct iteration. Applying
    a response format while tools are present can prevent compatible endpoints
    from emitting actual tool calls, so structured output is used only for calls
    without tools. Tool-loop responses remain prompt-constrained and are validated
    by CrewAI after the agent finishes.
    """

    structured_output_mode: StructuredOutputMode = StructuredOutputMode.AUTO
    truncated_response_retries: int = 2
    context_window_tokens: int = 0

    def _compact_if_oversized(
        self,
        messages: Any,
        tools: list[dict[str, Any]] | None,
    ) -> None:
        """Run CrewAI's compaction before sending a request past the window.

        CrewAI already implements this — ``summarize_messages`` preserves system
        messages, splits the rest at message boundaries and replaces them with a
        structured summary. What it lacks is a trigger: the executor invokes it
        only after a call raises a context-length error, and this adapter raises
        one only after the endpoint refuses. An endpoint that accepts whatever it
        is sent therefore disables the mechanism rather than firing it. Measured
        on one candidate, 22 of 214 calls carried prompts above the configured
        window — the largest 332,691 tokens against a 222,822 threshold — every
        one was accepted and billed, and the run recorded zero compaction events
        while spending 13.4M tokens.

        Calling it here rather than raising also removes a dependency on which
        executor is active, which is not this adapter's decision to make: with
        planning enabled CrewAI swaps in an executor that classifies the same
        exception as a failed step, and a measured run turned one oversized
        request into ``Step 6 failed (90.5s, 11 tool calls)`` and a replan, so
        the step's work was discarded and the prompt was never reduced.

        Only the older turns are handed over. CrewAI summarizes everything that
        is not a system message, which for this stage discards the evidence the
        current step is reasoning from and leaves the agent re-fetching it; the
        recent turns are held back and re-attached so compaction bounds the
        request without erasing the working set.

        The list is summarized in place because that is the contract of the
        function and of the reactive path it mirrors: a request that had to be
        compacted to be sent must not leave the executor holding a history that
        will overflow again on the next turn.

        Nothing is compacted until the endpoint has priced at least one request.
        A local token count answers a different question than the endpoint's
        meter — measured here, estimates of 194,043 and 180,870 were billed as
        60,202 and 48,228 — so acting on an uncalibrated estimate discards
        evidence to stay under a limit the request was never near.
        """
        if _SUMMARIZING.get():
            return
        limit = self.get_context_window_size()
        if limit <= 0 or isinstance(messages, str) or not messages:
            return
        raw = _estimated_request_tokens(messages, tools, self.model)
        _PENDING_ESTIMATE.set(raw)
        scale, samples = calibration_state(self.model)
        if not samples:
            return
        estimated = int(raw * scale)
        if estimated <= limit:
            return

        from crewai.utilities.agent_utils import summarize_messages

        older, preserved = _split_at_preserved_tail(messages)
        if not older:
            logger.warning(
                "Request estimated at %d tokens exceeds the %d-token window but "
                "carries only %d recent turns; sending it uncompacted",
                estimated,
                limit,
                len(preserved),
            )
            return
        logger.warning(
            "Request estimated at %d tokens (raw %d x %.3f from %d replies) "
            "exceeds the %d-token window; compacting %d earlier turns and "
            "keeping %d",
            estimated,
            raw,
            scale,
            samples,
            limit,
            len(older),
            len(preserved),
        )
        token = _SUMMARIZING.set(True)
        try:
            summarize_messages(
                messages=older,
                llm=self,
                callbacks=[],
                verbose=False,
            )
            messages[:] = older + preserved
        except Exception:
            # Compaction is an optimization on the way to a call that can still
            # be attempted. Losing the request because the summarizer failed
            # would be a worse outcome than sending the prompt it could not
            # shrink, so the failure is recorded and the call proceeds.
            logger.warning("Compaction failed; sending the request as-is", exc_info=True)
            return
        finally:
            _SUMMARIZING.reset(token)

        remaining_raw = _estimated_request_tokens(messages, tools, self.model)
        _PENDING_ESTIMATE.set(remaining_raw)
        remaining = int(remaining_raw * scale)
        if remaining > limit:
            logger.warning(
                "History still estimated at %d tokens after compaction; sending "
                "it rather than compacting again",
                remaining,
            )
        else:
            logger.info("Compacted request from %d to %d tokens", estimated, remaining)

    def get_context_window_size(self) -> int:
        """Return the stated window, falling back to CrewAI's inference.

        CrewAI derives the window from the model identifier, which a gateway
        alias defeats: ``gpt-5.6-luna`` resolved to 890,439 tokens while the
        gateway refused a 261,781-token prompt. Summarization sizes its chunks by
        this number, so an over-estimate collapses the history into a single
        chunk that overflows again — the compaction call itself then fails.

        The usage ratio is applied to a stated window for the same reason CrewAI
        applies it to an inferred one: the reply has to fit alongside the prompt.

        While summarization is running the answer is deliberately smaller. This
        is the number ``_split_messages_into_chunks`` sizes a chunk by, and each
        chunk is then wrapped in a system prompt and an instruction — so a chunk
        measured against the whole window produces a request larger than it.
        Three compaction calls in one run were refused for ``context_too_large``
        on exactly that arithmetic.
        """
        if not self.context_window_tokens:
            window = super().get_context_window_size()
        else:
            from crewai.llm import CONTEXT_WINDOW_USAGE_RATIO

            window = int(self.context_window_tokens * CONTEXT_WINDOW_USAGE_RATIO)
        if _SUMMARIZING.get():
            return int(window * SUMMARIZATION_WINDOW_RATIO)
        return window

    def call(
        self,
        messages: Any,
        tools: list[dict[str, Any]] | None = None,
        callbacks: list[Any] | None = None,
        available_functions: dict[str, Any] | None = None,
        from_task: Any = None,
        from_agent: Any = None,
        response_model: type[Any] | None = None,
    ) -> str | Any:
        self._compact_if_oversized(messages, tools)
        mode = self._mode_for_call(tools, response_model)
        for attempt in range(self.truncated_response_retries + 1):
            try:
                result = self._call_once(
                    mode=mode,
                    messages=messages,
                    tools=tools,
                    callbacks=callbacks,
                    available_functions=available_functions,
                    from_task=from_task,
                    from_agent=from_agent,
                    response_model=response_model,
                )
                if result is not None and result != "":
                    return result
                if attempt >= self.truncated_response_retries:
                    return result
                logger.warning(
                    "LLM returned no content; retrying identical request "
                    "(attempt %d/%d)",
                    attempt + 1,
                    self.truncated_response_retries,
                )
                time.sleep(min(2**attempt, 4))
            except (APIConnectionError, APITimeoutError, ConnectionError) as error:
                if (
                    not _is_transport_failure(error)
                    or attempt >= self.truncated_response_retries
                ):
                    raise
                logger.warning(
                    "LLM transport failed; retrying identical request "
                    "(attempt %d/%d)",
                    attempt + 1,
                    self.truncated_response_retries,
                )
                time.sleep(min(2**attempt, 4))
            except APIStatusError as error:
                translated = _as_context_length_error(error)
                if translated is not None:
                    raise translated from error
                if (
                    not _is_transient_status(error)
                    or attempt >= self.truncated_response_retries
                ):
                    raise
                logger.warning(
                    "Endpoint returned a retryable status %s; retrying identical "
                    "request (attempt %d/%d)",
                    getattr(error, "status_code", "unknown"),
                    attempt + 1,
                    self.truncated_response_retries,
                )
                time.sleep(min(2**attempt, 4))
            except ValidationError as error:
                salvaged = _salvage_structured_output(error, response_model)
                if salvaged is not None:
                    return salvaged
                if not _is_unparseable_json(error) or attempt >= self.truncated_response_retries:
                    raise
                logger.warning(
                    "Structured LLM response was not valid JSON; retrying identical request "
                    "(attempt %d/%d)",
                    attempt + 1,
                    self.truncated_response_retries,
                )
                time.sleep(min(2**attempt, 4))
        msg = "structured-output retry loop exited unexpectedly"
        raise AssertionError(msg)

    def _call_once(
        self,
        *,
        mode: StructuredOutputMode,
        messages: Any,
        tools: list[dict[str, Any]] | None,
        callbacks: list[Any] | None,
        available_functions: dict[str, Any] | None,
        from_task: Any,
        from_agent: Any,
        response_model: type[Any] | None,
    ) -> str | Any:
        if mode == StructuredOutputMode.JSON_OBJECT:
            token = _JSON_OBJECT_REQUEST.set(True)
            try:
                result = super().call(
                    messages=messages,
                    tools=tools,
                    callbacks=callbacks,
                    available_functions=available_functions,
                    from_task=from_task,
                    from_agent=from_agent,
                    response_model=None,
                )
            finally:
                _JSON_OBJECT_REQUEST.reset(token)
            return self._validate_json_object(result, response_model)

        schema_model = (
            response_model if mode == StructuredOutputMode.JSON_SCHEMA else None
        )
        return OpenAICompletion.call(
            self._caller_for(schema_model),
            messages=messages,
            tools=tools,
            callbacks=callbacks,
            available_functions=available_functions,
            from_task=from_task,
            from_agent=from_agent,
            response_model=schema_model,
        )

    async def acall(
        self,
        messages: Any,
        tools: list[dict[str, Any]] | None = None,
        callbacks: list[Any] | None = None,
        available_functions: dict[str, Any] | None = None,
        from_task: Any = None,
        from_agent: Any = None,
        response_model: type[Any] | None = None,
    ) -> str | Any:
        mode = await self._amode_for_call(tools, response_model)
        for attempt in range(self.truncated_response_retries + 1):
            try:
                result = await self._acall_once(
                    mode=mode,
                    messages=messages,
                    tools=tools,
                    callbacks=callbacks,
                    available_functions=available_functions,
                    from_task=from_task,
                    from_agent=from_agent,
                    response_model=response_model,
                )
                if result is not None and result != "":
                    return result
                if attempt >= self.truncated_response_retries:
                    return result
                logger.warning(
                    "LLM returned no content; retrying identical request "
                    "(attempt %d/%d)",
                    attempt + 1,
                    self.truncated_response_retries,
                )
                await asyncio.sleep(min(2**attempt, 4))
            except (APIConnectionError, APITimeoutError, ConnectionError) as error:
                if (
                    not _is_transport_failure(error)
                    or attempt >= self.truncated_response_retries
                ):
                    raise
                logger.warning(
                    "LLM transport failed; retrying identical request "
                    "(attempt %d/%d)",
                    attempt + 1,
                    self.truncated_response_retries,
                )
                await asyncio.sleep(min(2**attempt, 4))
            except APIStatusError as error:
                translated = _as_context_length_error(error)
                if translated is not None:
                    raise translated from error
                if (
                    not _is_transient_status(error)
                    or attempt >= self.truncated_response_retries
                ):
                    raise
                logger.warning(
                    "Endpoint returned a retryable status %s; retrying identical "
                    "request (attempt %d/%d)",
                    getattr(error, "status_code", "unknown"),
                    attempt + 1,
                    self.truncated_response_retries,
                )
                await asyncio.sleep(min(2**attempt, 4))
            except ValidationError as error:
                salvaged = _salvage_structured_output(error, response_model)
                if salvaged is not None:
                    return salvaged
                if not _is_unparseable_json(error) or attempt >= self.truncated_response_retries:
                    raise
                logger.warning(
                    "Structured LLM response was not valid JSON; retrying identical request "
                    "(attempt %d/%d)",
                    attempt + 1,
                    self.truncated_response_retries,
                )
                await asyncio.sleep(min(2**attempt, 4))
        msg = "structured-output retry loop exited unexpectedly"
        raise AssertionError(msg)

    async def _acall_once(
        self,
        *,
        mode: StructuredOutputMode,
        messages: Any,
        tools: list[dict[str, Any]] | None,
        callbacks: list[Any] | None,
        available_functions: dict[str, Any] | None,
        from_task: Any,
        from_agent: Any,
        response_model: type[Any] | None,
    ) -> str | Any:
        if mode == StructuredOutputMode.JSON_OBJECT:
            token = _JSON_OBJECT_REQUEST.set(True)
            try:
                result = await super().acall(
                    messages=messages,
                    tools=tools,
                    callbacks=callbacks,
                    available_functions=available_functions,
                    from_task=from_task,
                    from_agent=from_agent,
                    response_model=None,
                )
            finally:
                _JSON_OBJECT_REQUEST.reset(token)
            return self._validate_json_object(result, response_model)

        schema_model = (
            response_model if mode == StructuredOutputMode.JSON_SCHEMA else None
        )
        return await OpenAICompletion.acall(
            self._caller_for(schema_model),
            messages=messages,
            tools=tools,
            callbacks=callbacks,
            available_functions=available_functions,
            from_task=from_task,
            from_agent=from_agent,
            response_model=schema_model,
        )

    def _get_sync_client(self) -> Any:
        """Return the shared client with reasoning capture attached."""
        client = super()._get_sync_client()
        attach_reasoning_capture(client)
        return client

    def _get_async_client(self) -> Any:
        """Return the shared async client with reasoning capture attached."""
        client = super()._get_async_client()
        attach_reasoning_capture(client)
        return client

    def _caller_for(self, response_model: type[Any] | None) -> CompatibleCompletion:
        """Return the view of this LLM that may carry a schema safely.

        Streaming and structured output cannot be combined over the OpenAI SDK:
        its streaming helper re-parses the whole accumulated body after every
        chunk with a partial JSON parser, so a reply that opens with a preamble,
        a markdown fence, or a leaked reasoning block dies on its first content
        chunk. The failure is a bare ``ValueError`` from the parser rather than
        a validation error, so it names no field, is indistinguishable from a
        transport fault, and discards the body — leaving nothing to salvage and
        no way to tell that a retry is even worth attempting.

        A structured reply cannot be consumed incrementally anyway, so the
        stream buys nothing here and is dropped for exactly these calls. Tool
        loops and free-text replies keep streaming.
        """
        if response_model is None or not self.stream:
            return self
        return self.model_copy(update={"stream": False})

    def _prepare_completion_params(
        self,
        messages: list[LLMMessage],
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        params = super()._prepare_completion_params(messages, tools)
        if _JSON_OBJECT_REQUEST.get():
            params["response_format"] = {"type": "json_object"}
        return params

    def _mode_for_call(
        self,
        tools: list[dict[str, Any]] | None,
        response_model: type[Any] | None,
    ) -> StructuredOutputMode:
        if tools or response_model is None:
            return StructuredOutputMode.PROMPT
        return self._resolve_structured_output_mode()

    async def _amode_for_call(
        self,
        tools: list[dict[str, Any]] | None,
        response_model: type[Any] | None,
    ) -> StructuredOutputMode:
        if tools or response_model is None:
            return StructuredOutputMode.PROMPT
        return await asyncio.to_thread(self._resolve_structured_output_mode)

    def _resolve_structured_output_mode(self) -> StructuredOutputMode:
        if self.structured_output_mode != StructuredOutputMode.AUTO:
            return self.structured_output_mode

        cache_key = (str(self.base_url).rstrip("/"), self.model)
        with _CAPABILITY_LOCK:
            cached = _CAPABILITY_CACHE.get(cache_key)
            if cached is not None:
                return cached

            for mode in (
                StructuredOutputMode.JSON_SCHEMA,
                StructuredOutputMode.JSON_OBJECT,
            ):
                if self._probe_structured_output(mode):
                    _CAPABILITY_CACHE[cache_key] = mode
                    logger.info(
                        "Structured output capability: model=%s, base_url=%s, mode=%s",
                        self.model,
                        self.base_url,
                        mode.value,
                    )
                    return mode

            logger.warning(
                "Endpoint supports neither JSON Schema nor JSON object response format; "
                "using prompt-constrained JSON for model=%s, base_url=%s",
                self.model,
                self.base_url,
            )
            _CAPABILITY_CACHE[cache_key] = StructuredOutputMode.PROMPT
            return StructuredOutputMode.PROMPT

    def _probe_structured_output(self, mode: StructuredOutputMode) -> bool:
        response_format: dict[str, Any]
        if mode == StructuredOutputMode.JSON_SCHEMA:
            response_format = {
                "type": "json_schema",
                "json_schema": {
                    "name": "vdentify_capability_probe",
                    "strict": True,
                    "schema": {
                        "type": "object",
                        "properties": {"ok": {"type": "boolean"}},
                        "required": ["ok"],
                        "additionalProperties": False,
                    },
                },
            }
        elif mode == StructuredOutputMode.JSON_OBJECT:
            response_format = {"type": "json_object"}
        else:
            msg = f"Cannot probe structured output mode {mode.value!r}"
            raise ValueError(msg)

        try:
            response = self._get_sync_client().chat.completions.create(
                model=self.model,
                messages=[
                    {
                        "role": "system",
                        "content": "Return only valid JSON matching the requested format.",
                    },
                    {"role": "user", "content": "Return JSON with ok set to true."},
                ],
                max_tokens=128,
                response_format=response_format,
            )
        except APIStatusError as error:
            if error.status_code in {400, 404, 422}:
                logger.debug(
                    "Structured output mode %s rejected by %s for model %s: %s",
                    mode.value,
                    self.base_url,
                    self.model,
                    error,
                )
                return False
            raise

        content = response.choices[0].message.content if response.choices else None
        if not content:
            logger.warning(
                "Structured output probe for mode %s returned empty content; "
                "the endpoint accepted the contract",
                mode.value,
            )
            return True
        try:
            TypeAdapter(dict[str, Any]).validate_json(content)
        except ValidationError:
            logger.warning(
                "Structured output mode %s returned a non-object reply from %s for "
                "model %s; treating the mode as unsupported",
                mode.value,
                self.base_url,
                self.model,
            )
            return False
        return True

    @staticmethod
    def _validate_json_object(
        result: Any,
        response_model: type[Any] | None,
    ) -> Any:
        if response_model is None:
            return result
        return response_model.model_validate_json(result)


class AnthropicSalvagingCompletion(AnthropicCompletion):
    """Native-Anthropic adapter that reads a wrapped object out of its own answer.

    CrewAI's Anthropic provider validates structured output with
    ``response_model.model_validate_json(text)`` on the raw response text, with no
    allowance for anything around the object. A model that fences its JSON — which
    is ordinary behaviour, and what the prompt's own examples look like — therefore
    fails the whole call: one measured run lost its finished report to
    ``Invalid JSON: expected value at line 1 column 1`` with a complete, correct
    object sitting inside the fence.

    Re-requesting cannot help, because the same prompt produces the same fence. The
    answer is already in hand, so it is read out instead. This is the same recovery
    :class:`CompatibleCompletion` applies on the OpenAI-compatible path, against the
    same error shape; without it the two adapters disagreed about whether a fenced
    answer is an answer, and which one a run got depended only on the model name.
    """

    def call(
        self,
        messages: str | list[LLMMessage],
        tools: list[dict[str, Any]] | None = None,
        callbacks: list[Any] | None = None,
        available_functions: dict[str, Any] | None = None,
        from_task: Any | None = None,
        from_agent: Any | None = None,
        response_model: type[Any] | None = None,
    ) -> str | Any:
        try:
            return super().call(
                messages,
                tools,
                callbacks,
                available_functions,
                from_task,
                from_agent,
                response_model,
            )
        except ValidationError as error:
            if not _is_unparseable_json(error):
                # A schema mismatch is a rejected judgement, not a formatting
                # artifact. Salvage has nothing to offer it.
                raise
            # CrewAI's external boundary accepts either a Pydantic model class or a
            # provider response-format object. Salvage can validate only the former.
            salvage_model = (
                response_model
                if isinstance(response_model, type)
                else self.response_format
                if isinstance(self.response_format, type)
                else None
            )
            salvaged = _salvage_structured_output(error, salvage_model)
            if salvaged is None:
                raise
            return salvaged
