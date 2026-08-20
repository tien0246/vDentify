"""Repository-owned analysis-skill catalog.

Skills remain available to the candidate analyst at metadata level and can be loaded
on demand. The primary pipeline deliberately does not pre-select procedures from
structural diff signals.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

ANALYSIS_SKILLS_ROOT = Path(__file__).resolve().parent.parent / "analysis_skills"


@dataclass(frozen=True)
class AnalysisSkillDefinition:
    """Repository-owned contract for one falsifiable investigation procedure."""

    identifier: str
    source_text: str
    content_digest: str
    #: Frontmatter activation description. Read on its own to build the catalog an
    #: analyst chooses from, so a procedure is named without its full text being
    #: supplied first.
    description: str = ""
    #: Instruction body without frontmatter: the proof obligations themselves.
    body: str = ""


def _frontmatter_and_body(text: str, path: Path) -> tuple[dict[str, object], str]:
    match = re.match(r"\A---\s*\n(.*?)\n---\s*\n(.*)\Z", text, re.DOTALL)
    if match is None:
        msg = f"Analysis skill has no YAML frontmatter: {path}"
        raise ValueError(msg)
    frontmatter = yaml.safe_load(match.group(1))
    if not isinstance(frontmatter, dict):
        msg = f"Analysis skill frontmatter is not a mapping: {path}"
        raise TypeError(msg)
    return frontmatter, match.group(2).strip()


@lru_cache(maxsize=1)
def analysis_skill_catalog() -> dict[str, AnalysisSkillDefinition]:
    """Load every repository-owned analysis skill and hash its exact content."""
    catalog: dict[str, AnalysisSkillDefinition] = {}
    for path in sorted(ANALYSIS_SKILLS_ROOT.glob("*/SKILL.md")):
        raw = path.read_text(encoding="utf-8")
        frontmatter, body = _frontmatter_and_body(raw, path)
        identifier = str(frontmatter.get("name", ""))
        description = str(frontmatter.get("description", ""))
        if identifier != path.parent.name:
            msg = f"Analysis skill name {identifier!r} does not match {path.parent.name!r}"
            raise ValueError(msg)
        if not description or not body:
            msg = f"Analysis skill is missing description or instructions: {path}"
            raise ValueError(msg)

        references_dir = path.parent / "references"
        references = (
            tuple(item for item in sorted(references_dir.rglob("*")) if item.is_file())
            if references_dir.is_dir()
            else ()
        )
        digest = hashlib.sha256()
        digest.update(raw.encode("utf-8"))
        for reference in references:
            digest.update(reference.relative_to(path.parent).as_posix().encode("utf-8"))
            digest.update(b"\0")
            digest.update(reference.read_bytes())
        catalog[identifier] = AnalysisSkillDefinition(
            identifier=identifier,
            source_text=raw,
            content_digest=digest.hexdigest(),
            description=description,
            body=body,
        )
    return catalog
