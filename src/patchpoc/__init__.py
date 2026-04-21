"""PatchPOC - AI-powered multi-agent binary patch analysis for vulnerability discovery."""

__version__ = "0.2.0"

from patchpoc.cwe_taxonomy import cwe_match_score, is_related, normalize_cwe

__all__ = ["cwe_match_score", "is_related", "normalize_cwe"]
