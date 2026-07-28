"""Preprocessing module — Docker orchestration, caching, and artifact management."""

from patchpoc.preprocessing.artifacts import PreprocessingArtifacts
from patchpoc.preprocessing.cache import compute_binary_hash, is_cached
from patchpoc.preprocessing.docker import (
    run_preprocessing,
    start_mcp_servers,
    stop_mcp_servers,
)

__all__ = [
    "PreprocessingArtifacts",
    "compute_binary_hash",
    "is_cached",
    "run_preprocessing",
    "start_mcp_servers",
    "stop_mcp_servers",
]
