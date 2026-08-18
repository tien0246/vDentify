"""Deterministic, candidate-local selection of analysis procedures.

Selection consumes only typed CTree facts and typed evidence requests.  It does not
inspect identifiers, rendered code, taxonomy data, advisory metadata, or expected
results.  CrewAI integration lives in :mod:`vdentify.agents.candidate_analyst`; this
module is the policy and remains usable without constructing an agent.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

from vdentify.schemas.models import (
    AnalysisSkillProvenance,
    EvidenceRequest,
    FunctionEvidencePair,
)

ANALYSIS_SKILLS_ROOT = Path(__file__).resolve().parent.parent / "analysis_skills"
SKILL_SELECTOR_VERSION = 2


@dataclass(frozen=True)
class AnalysisSkillDefinition:
    """Repository-owned contract for one falsifiable investigation procedure.

    Only what a run consumes is retained. ``source_text`` is what the cache
    fingerprint hashes and ``content_digest`` is what the audit record names, so
    the digest covers the referenced files too even though a run never reads them
    directly. How a skill has to be written — numbered proof obligations, an
    unresolved-condition rule, a prohibited-inference rule — is an authoring
    contract checked by the test suite, not a parse this module performs: deriving
    those from prose here would let an editorial rewording of one ``SKILL.md``
    abort every run through the selector on the way to producing fields nothing
    reads.
    """

    identifier: str
    source_text: str
    content_digest: str


@dataclass(frozen=True)
class SkillActivationRule:
    """Auditable conjunction of independent structural requirements."""

    skill_id: str
    required_signals: frozenset[str]
    alternative_signal_groups: tuple[frozenset[str], ...] = ()
    required_added_signals: frozenset[str] = frozenset()
    required_removed_signals: frozenset[str] = frozenset()
    required_work_order_kinds: frozenset[str] = frozenset()

    def matches(
        self,
        profile: CandidateSignalProfile,
        work_order_kinds: frozenset[str],
    ) -> bool:
        return (
            self.required_signals <= profile.signals
            and self.required_added_signals <= profile.added_signals
            and self.required_removed_signals <= profile.removed_signals
            and self.required_work_order_kinds <= work_order_kinds
            and all(
                group & profile.signals
                for group in self.alternative_signal_groups
            )
        )


@dataclass(frozen=True)
class CandidateSignalProfile:
    """Side-aware structural facts for one deterministic changed hunk."""

    signals: frozenset[str]
    added_signals: frozenset[str]
    removed_signals: frozenset[str]


# Each rule needs multiple independent CTree facts.  A single call, branch, write,
# cast, or loop is deliberately insufficient.  Rules describe invariant procedures,
# not conclusions; selecting one only makes its proof obligations available.
_ACTIVATION_RULES = (
    SkillActivationRule(
        skill_id="bounds-capacity-guard",
        required_signals=frozenset({"control", "memory_access", "memory_write"}),
        alternative_signal_groups=(frozenset({"arithmetic", "update"}),),
    ),
    SkillActivationRule(
        skill_id="managed-reachability-root",
        required_signals=frozenset({"call", "control", "memory_write"}),
        alternative_signal_groups=(frozenset({"arithmetic", "memory_access"}),),
    ),
    SkillActivationRule(
        skill_id="arithmetic-domain-consumer",
        required_signals=frozenset({"arithmetic", "control", "memory_access"}),
        alternative_signal_groups=(frozenset({"conversion", "update"}),),
    ),
    SkillActivationRule(
        skill_id="parser-structural-consistency",
        required_signals=frozenset({"control", "loop", "memory_access", "update"}),
    ),
    SkillActivationRule(
        skill_id="return-status-nullability-contract",
        required_signals=frozenset({"call", "control", "return"}),
        alternative_signal_groups=(frozenset({"comparison", "conversion"}),),
    ),
    SkillActivationRule(
        skill_id="resource-release-accounting",
        required_signals=frozenset({"call", "memory_access", "memory_write"}),
        required_added_signals=frozenset({"memory_write"}),
    ),
)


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
    """Load every repository-owned analysis skill.

    Validation here covers only what makes a skill addressable: the frontmatter
    name is the identifier selection and CrewAI activation both resolve by, and a
    skill with no description or no body cannot be offered to an agent at all.
    """
    catalog: dict[str, AnalysisSkillDefinition] = {}
    for path in sorted(ANALYSIS_SKILLS_ROOT.glob("*/SKILL.md")):
        raw = path.read_text(encoding="utf-8")
        frontmatter, body = _frontmatter_and_body(raw, path)
        identifier = str(frontmatter.get("name", ""))
        description = str(frontmatter.get("description", ""))
        if identifier != path.parent.name:
            msg = f"Analysis skill name {identifier!r} does not match {path.parent.name!r}"
            raise ValueError(
                msg,
            )
        if not description or not body:
            msg = f"Analysis skill is missing description or instructions: {path}"
            raise ValueError(msg)
        references_dir = path.parent / "references"
        references = tuple(
            item
            for item in sorted(references_dir.rglob("*"))
            if item.is_file()
        ) if references_dir.is_dir() else ()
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
        )
    return catalog


def _candidate_signal_profiles(
    candidate: FunctionEvidencePair,
) -> tuple[CandidateSignalProfile, ...]:
    profiles: list[CandidateSignalProfile] = []
    for hunk in candidate.structured_diff_hunks:
        by_side = {
            side: frozenset(
                signal
                for profile in hunk.selection_signals
                if profile.side == side
                for signal in profile.signals
            )
            for side in ("before", "after")
        }
        before = by_side["before"]
        after = by_side["after"]
        profiles.append(
            CandidateSignalProfile(
                signals=before | after,
                added_signals=after - before,
                removed_signals=before - after,
            ),
        )
    return tuple(profiles)


def select_analysis_skill_ids(
    candidate: FunctionEvidencePair,
    work_orders: Iterable[EvidenceRequest] = (),
) -> tuple[str, ...]:
    """Select only procedures supported by conservative structural predicates."""
    profiles = _candidate_signal_profiles(candidate)
    work_order_kinds = frozenset(order.kind for order in work_orders)
    selected = tuple(
        sorted(
            rule.skill_id
            for rule in _ACTIVATION_RULES
            if any(rule.matches(profile, work_order_kinds) for profile in profiles)
        ),
    )
    catalog = analysis_skill_catalog()
    unknown = sorted(set(selected) - set(catalog))
    if unknown:
        msg = f"Skill selector references unknown skills: {', '.join(unknown)}"
        raise RuntimeError(msg)
    return selected


def managed_root_signature_present(candidate: FunctionEvidencePair) -> bool:
    """Whether the changed CTree operations carry the managed-root registry shape.

    This is the structural half of the managed-reachability trigger, read straight
    off the candidate's diff hunks so it never depends on what a round's model
    output did or did not retain. A region with a call, control flow, a memory
    write, and arithmetic or access updates is where a registry entry write, a
    cursor advance, and a bracketed span live; the shape activates the procedure's
    evidence frontier, it does not establish that a registry is scanned or that
    reclamation occurs.
    """
    rule = next(
        rule
        for rule in _ACTIVATION_RULES
        if rule.skill_id == "managed-reachability-root"
    )
    profiles = _candidate_signal_profiles(candidate)
    return any(rule.matches(profile, frozenset()) for profile in profiles)


def selected_skill_provenance(
    skill_ids: Iterable[str],
) -> tuple[AnalysisSkillProvenance, ...]:
    """Resolve selected IDs to stable audit records in deterministic order."""
    catalog = analysis_skill_catalog()
    records: list[AnalysisSkillProvenance] = []
    for skill_id in sorted(set(skill_ids)):
        try:
            definition = catalog[skill_id]
        except KeyError as error:
            msg = f"Unknown analysis skill: {skill_id}"
            raise ValueError(msg) from error
        records.append(
            AnalysisSkillProvenance(
                skill_id=skill_id,
                content_digest=definition.content_digest,
            ),
        )
    return tuple(records)


def selector_contract() -> dict[str, object]:
    """Return the data-driven policy surface used by cache fingerprinting."""
    return {
        "version": SKILL_SELECTOR_VERSION,
        "rules": [
            {
                "skill_id": rule.skill_id,
                "required_signals": sorted(rule.required_signals),
                "alternative_signal_groups": [
                    sorted(group) for group in rule.alternative_signal_groups
                ],
                "required_added_signals": sorted(rule.required_added_signals),
                "required_removed_signals": sorted(rule.required_removed_signals),
                "required_work_order_kinds": sorted(rule.required_work_order_kinds),
            }
            for rule in _ACTIVATION_RULES
        ],
    }
