"""Preprocessing module — Docker orchestration, caching, and artifact management."""

from vdentify.preprocessing.artifacts import PreprocessingArtifacts
from vdentify.preprocessing.cache import compute_binary_hash, is_cached
from vdentify.preprocessing.docker import (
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
