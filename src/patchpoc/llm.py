from langchain_core.language_models import BaseLanguageModel
from langchain_openai import ChatOpenAI
from patchpoc.settings import Settings


def create_llm(settings: Settings) -> BaseLanguageModel:
    return ChatOpenAI(
        model=settings.openai_model,
        temperature=settings.openai_temperature,
        api_key=settings.openai_api_key,
    )
