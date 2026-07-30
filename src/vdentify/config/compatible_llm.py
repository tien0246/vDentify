"""Portable CrewAI adapter for OpenAI-compatible chat-completion APIs."""

from __future__ import annotations

import asyncio
from contextvars import ContextVar
from enum import Enum
import logging
from threading import Lock
import time
from typing import Any

from openai import APIStatusError
from pydantic import TypeAdapter, ValidationError

from crewai.llms.providers.openai.completion import OpenAICompletion
from crewai.utilities.types import LLMMessage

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


def _is_truncated_json(error: ValidationError) -> bool:
    """Return whether structured output ended before its JSON value completed."""
    return any(
        detail["type"] == "json_invalid"
        and "EOF while parsing" in str(detail.get("ctx", {}).get("error", ""))
        for detail in error.errors(include_url=False)
    )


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
                return self._call_once(
                    mode=mode,
                    messages=messages,
                    tools=tools,
                    callbacks=callbacks,
                    available_functions=available_functions,
                    from_task=from_task,
                    from_agent=from_agent,
                    response_model=response_model,
                )
            except ValidationError as error:
                if not _is_truncated_json(error) or attempt >= self.truncated_response_retries:
                    raise
                logger.warning(
                    "Structured LLM response was truncated; retrying identical request "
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

        return super().call(
            messages=messages,
            tools=tools,
            callbacks=callbacks,
            available_functions=available_functions,
            from_task=from_task,
            from_agent=from_agent,
            response_model=(
                response_model
                if mode == StructuredOutputMode.JSON_SCHEMA
                else None
            ),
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
                return await self._acall_once(
                    mode=mode,
                    messages=messages,
                    tools=tools,
                    callbacks=callbacks,
                    available_functions=available_functions,
                    from_task=from_task,
                    from_agent=from_agent,
                    response_model=response_model,
                )
            except ValidationError as error:
                if not _is_truncated_json(error) or attempt >= self.truncated_response_retries:
                    raise
                logger.warning(
                    "Structured LLM response was truncated; retrying identical request "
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

        return await super().acall(
            messages=messages,
            tools=tools,
            callbacks=callbacks,
            available_functions=available_functions,
            from_task=from_task,
            from_agent=from_agent,
            response_model=(
                response_model
                if mode == StructuredOutputMode.JSON_SCHEMA
                else None
            ),
        )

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
