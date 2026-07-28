"""vDentify - AI-powered multi-agent binary patch analysis for vulnerability discovery."""

import os

# vDentify does not emit usage or tracing data to CrewAI services.
os.environ["CREWAI_DISABLE_TELEMETRY"] = "true"
os.environ["CREWAI_DISABLE_TRACKING"] = "true"
os.environ["OTEL_SDK_DISABLED"] = "true"

__version__ = "0.2.0"

from vdentify.cwe_taxonomy import cwe_match_score, is_related, normalize_cwe

__all__ = ["cwe_match_score", "is_related", "normalize_cwe"]
