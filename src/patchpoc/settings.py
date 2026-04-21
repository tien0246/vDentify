from typing import Optional, Literal
from pathlib import Path
from pydantic import BaseModel, Field
import yaml


class Settings(BaseModel):
    
    # LLM Provider Configuration
    llm_provider: Literal["openai", "azure-openai", "deepseek", "ollama"] = "openai"
    
    # OpenAI Configuration
    openai_api_key: Optional[str] = None
    openai_model: str = "gpt-4o"
    openai_temperature: float = 0.1
    openai_base_url: Optional[str] = None
    
    # Azure OpenAI Configuration
    azure_openai_api_key: Optional[str] = None
    azure_openai_endpoint: Optional[str] = None
    azure_openai_deployment: Optional[str] = None
    azure_openai_api_version: str = "2024-02-01"
    
    # DeepSeek Configuration
    deepseek_api_key: Optional[str] = None
    deepseek_model: str = "deepseek-chat"
    deepseek_base_url: str = "https://api.deepseek.com"
    
    # Ollama Configuration
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama2"
    
    # Common LLM settings
    temperature: float = 0.1
    max_tokens: Optional[int] = None
    
    # MCP Configuration
    mcp_diff_server_url: str = "http://diff-backend:8891"
    mcp_binql_server_url: str = "http://binql-backend:8892"
    
    # CodeQL Configuration
    codeql_binary_path: Optional[str] = None
    
    # Langfuse Configuration (observability and metrics)
    langfuse_public_key: Optional[str] = None
    langfuse_secret_key: Optional[str] = None
    langfuse_host: Optional[str] = None  # Optional, defaults to Langfuse cloud
    langfuse_enabled: bool = False
    
    # Storage Configuration
    analysis_storage_path: str = "./data/analyses"
    
    # Agent Configuration
    agent_max_iterations: int = 15
    agent_verbose: bool = True
    
    # Logging
    log_level: str = "INFO"


def load_config(config_path: Optional[Path] = None) -> dict:
    """Load configuration from YAML file."""
    if config_path is None:
        # Try default locations
        default_paths = [
            Path.home() / ".patchpoc" / "config.yml",
            Path.home() / ".patchpoc" / "config.yaml",
            Path(".patchpoc") / "config.yml",
            Path(".patchpoc") / "config.yaml",
            Path("config.yml"),
            Path("config.yaml"),
        ]
        
        for path in default_paths:
            if path.exists():
                config_path = path
                break
    
    if config_path is None or not config_path.exists():
        # Return empty dict to use defaults
        return {}
    
    with open(config_path, "r", encoding="utf-8") as f:
        config = yaml.safe_load(f) or {}
    
    return config


def get_settings(config_path: Optional[Path] = None) -> Settings:
    """Load settings from YAML config file, falling back to defaults."""
    config = load_config(config_path)
    return Settings(**config)
