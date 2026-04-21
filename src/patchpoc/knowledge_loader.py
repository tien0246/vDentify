"""Knowledge base loader for vulnerability pattern references.

Loads vulnerability pattern markdown files from knowledge/vuln-patterns/
and generates condensed reference material for agent prompts.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path

logger = logging.getLogger(__name__)


def _find_kb_dir() -> Path:
    """Locate the knowledge base directory relative to the project root."""
    # Try walking up from this file to find the knowledge/ directory
    current = Path(__file__).resolve().parent
    for _ in range(5):
        candidate = current / "knowledge" / "vuln-patterns"
        if candidate.is_dir():
            return candidate
        current = current.parent
    # Fallback: relative to CWD (common when running from repo root)
    cwd_candidate = Path.cwd() / "knowledge" / "vuln-patterns"
    if cwd_candidate.is_dir():
        return cwd_candidate
    # Last resort
    return Path(__file__).resolve().parents[2] / "knowledge" / "vuln-patterns"


def _find_kb_root() -> Path:
    """Locate the top-level knowledge/ directory."""
    current = Path(__file__).resolve().parent
    for _ in range(5):
        candidate = current / "knowledge"
        if candidate.is_dir():
            return candidate
        current = current.parent
    cwd_candidate = Path.cwd() / "knowledge"
    if cwd_candidate.is_dir():
        return cwd_candidate
    return Path(__file__).resolve().parents[2] / "knowledge"


_KB_DIR = _find_kb_dir()
_KB_ROOT = _find_kb_root()

# Pattern file → category mapping
_CATEGORIES = {
    "buffer-overflow.md": "Memory Safety",
    "use-after-free.md": "Memory Safety",
    "out-of-bounds.md": "Memory Safety",
    "uninitialized-memory.md": "Memory Safety",
    "integer-issues.md": "Integer & Type",
    "type-confusion.md": "Integer & Type",
    "format-string.md": "Format String",
    "race-conditions.md": "Concurrency",
    "null-pointer-deref.md": "Logic",
    "injection.md": "Injection",
    "auth-bypass.md": "Logic",
    "resource-management.md": "Resource Management",
    "crypto-weaknesses.md": "Cryptographic",
    "info-disclosure.md": "Information Disclosure",
    "input-controllability.md": "Exploitability Assessment",
}


def _extract_section(content: str, heading: str) -> str:
    """Extract content under a specific ## heading."""
    pattern = rf"^## {re.escape(heading)}\s*\n(.*?)(?=\n## |\Z)"
    match = re.search(pattern, content, re.MULTILINE | re.DOTALL)
    return match.group(1).strip() if match else ""


def _extract_title(content: str) -> str:
    """Extract the # title from markdown."""
    match = re.match(r"^# (.+)", content)
    return match.group(1).strip() if match else "Unknown"


def load_pattern_file(filename: str) -> dict[str, str] | None:
    """Load a single pattern file and return its sections.

    Returns:
        Dict with keys: title, overview, cwe_ids, indicators,
        patch_patterns, cross_function, exploit_primitives
    """
    path = _KB_DIR / filename
    if not path.exists():
        logger.warning("Knowledge base file not found: %s", path)
        return None

    content = path.read_text()
    return {
        "title": _extract_title(content),
        "overview": _extract_section(content, "Overview"),
        "cwe_ids": _extract_section(content, "CWE Identifiers"),
        "indicators": _extract_section(content, "Binary-Level Indicators"),
        "patch_patterns": _extract_section(content, "Patch Patterns"),
        "cross_function": _extract_section(content, "Cross-Function Analysis"),
        "exploit_primitives": _extract_section(content, "Exploit Primitives"),
    }


def get_indicator_summary() -> str:
    """Build a condensed cheat sheet of binary indicators and patch patterns.

    Used by the Code Analysis agent to recognize vulnerability fix patterns.
    Returns a compact reference string.
    """
    lines = ["VULNERABILITY PATTERN QUICK REFERENCE:"]

    for filename in sorted(_CATEGORIES.keys()):
        data = load_pattern_file(filename)
        if not data:
            continue

        category = _CATEGORIES[filename]
        title = data["title"]
        lines.append(f"\n### {title} ({category})")

        # Extract CWE IDs from the table
        cwe_section = data["cwe_ids"]
        cwes = re.findall(r"(CWE-\d+)", cwe_section)
        if cwes:
            lines.append(f"CWEs: {', '.join(cwes)}")

        # Include indicators section (compact)
        indicators = data["indicators"]
        if indicators:
            # Keep only the code comments (// lines) as compact indicators
            comments = [
                ln.strip()
                for ln in indicators.split("\n")
                if ln.strip().startswith("//")
            ]
            if comments:
                lines.append("Key patterns:")
                for c in comments[:6]:
                    lines.append(f"  {c}")

    return "\n".join(lines)


def get_classification_reference() -> str:
    """Build detailed classification reference for the Vuln Analysis agent.

    Includes CWE tables, exploit primitives, and patch pattern summaries.
    """
    lines = ["VULNERABILITY CLASSIFICATION KNOWLEDGE BASE:"]

    for filename in sorted(_CATEGORIES.keys()):
        data = load_pattern_file(filename)
        if not data:
            continue

        title = data["title"]
        lines.append(f"\n### {title}")

        # CWE table
        if data["cwe_ids"]:
            lines.append(data["cwe_ids"])

        # Exploit primitives (compact table)
        if data["exploit_primitives"]:
            lines.append("\nExploit Primitives:")
            lines.append(data["exploit_primitives"])

        # Cross-function analysis hints
        if data["cross_function"]:
            lines.append("\nCross-Function Analysis:")
            lines.append(data["cross_function"])

    return "\n".join(lines)


def get_patch_pattern_reference() -> str:
    """Build patch pattern reference for Code Analysis agent.

    Helps identify what security fixes look like at the binary level.
    """
    lines = ["SECURITY PATCH PATTERN REFERENCE:"]

    for filename in sorted(_CATEGORIES.keys()):
        data = load_pattern_file(filename)
        if not data:
            continue

        title = data["title"]
        if data["patch_patterns"]:
            lines.append(f"\n### {title} — Fix Patterns")
            lines.append(data["patch_patterns"])

    return "\n".join(lines)


def get_available_patterns() -> list[str]:
    """List all available pattern files."""
    if not _KB_DIR.exists():
        return []
    return [f.name for f in sorted(_KB_DIR.glob("*.md"))
            if f.name not in ("README.md", "index.md", "log.md")]


def get_codeql_query_reference() -> str:
    """Load the CodeQL binary database query reference.

    Returns a reference string with the Binary.qll schema, example queries
    for security analysis, and query tips. Used by CodeQL Query, Code Analysis,
    and Vuln Analysis agents to write effective QL queries.
    """
    ref_path = _KB_ROOT / "codeql-binary-reference.md"
    if not ref_path.exists():
        logger.warning("CodeQL query reference not found: %s", ref_path)
        return ""
    try:
        content = ref_path.read_text()
        # Strip the markdown title line, keep everything else
        lines = content.split("\n", 1)
        return lines[1].strip() if len(lines) > 1 else content.strip()
    except OSError as e:
        logger.warning("Failed to read CodeQL query reference: %s", e)
        return ""
