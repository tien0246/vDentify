"""CrewAI adapter for the OpenCode Go OpenAI-compatible API."""

from typing import Any

from crewai.llms.providers.openai.completion import OpenAICompletion


class OpenCodeCompletion(OpenAICompletion):
    """Use tool calling while leaving structured output validation to CrewAI.

    OpenCode Go supports chat-completion tools but does not accept OpenAI's
    native ``json_schema`` response format. CrewAI already includes the task's
    output schema in the prompt and validates the returned JSON afterward.
    """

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
        return super().call(
            messages=messages,
            tools=tools,
            callbacks=callbacks,
            available_functions=available_functions,
            from_task=from_task,
            from_agent=from_agent,
            response_model=None,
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
        return await super().acall(
            messages=messages,
            tools=tools,
            callbacks=callbacks,
            available_functions=available_functions,
            from_task=from_task,
            from_agent=from_agent,
            response_model=None,
        )
