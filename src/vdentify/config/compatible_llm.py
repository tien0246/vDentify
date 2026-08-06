"""Portable CrewAI adapter for OpenAI-compatible chat-completion APIs."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Iterator
from contextvars import ContextVar
from enum import Enum
from threading import Lock
from typing import Any

from crewai.llms.providers.openai.completion import OpenAICompletion
from crewai.utilities.types import LLMMessage
from openai import APIConnectionError, APIStatusError, APITimeoutError
from pydantic import TypeAdapter, ValidationError

logger = logging.getLogger(__name__)


class StructuredOutputMode(str, Enum):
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

    def get_context_window_size(self) -> int:
        """Return the stated window, falling back to CrewAI's inference.

        CrewAI derives the window from the model identifier, which a gateway
        alias defeats: ``gpt-5.6-luna`` resolved to 890,439 tokens while the
        gateway refused a 261,781-token prompt. Summarization sizes its chunks by
        this number, so an over-estimate collapses the history into a single
        chunk that overflows again — the compaction call itself then fails.

        The usage ratio is applied to a stated window for the same reason CrewAI
        applies it to an inferred one: the reply has to fit alongside the prompt.
        """
        if not self.context_window_tokens:
            return super().get_context_window_size()
        from crewai.llm import CONTEXT_WINDOW_USAGE_RATIO

        return int(self.context_window_tokens * CONTEXT_WINDOW_USAGE_RATIO)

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
            except (APIConnectionError, APITimeoutError):
                if attempt >= self.truncated_response_retries:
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
                if translated is None:
                    raise
                raise translated from error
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
        raise AssertionError("structured-output retry loop exited unexpectedly")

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
            except (APIConnectionError, APITimeoutError):
                if attempt >= self.truncated_response_retries:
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
                if translated is None:
                    raise
                raise translated from error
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
        raise AssertionError("structured-output retry loop exited unexpectedly")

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
            raise ValueError(f"Cannot probe structured output mode {mode.value!r}")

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
        except ValidationError as error:
            raise RuntimeError(
                f"Endpoint accepted {mode.value} but returned invalid object JSON"
            ) from error
        return True

    @staticmethod
    def _validate_json_object(
        result: Any,
        response_model: type[Any] | None,
    ) -> Any:
        if response_model is None:
            return result
        return response_model.model_validate_json(result)
