"""Deterministic evidence gathering and frontier discovery for the analysis pipeline.

These helpers build the compact per-candidate evidence bundle, discover the
frontier-expansion candidates, and provide the shared MCP call/parse utilities.
All public functions are pure helpers with no side-effects beyond logging.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from collections import defaultdict
from typing import TYPE_CHECKING, Literal, cast

if TYPE_CHECKING:
    from vdentify.schemas.models import (
        CandidateFunction,
        EvidenceBundle,
        FunctionEvidencePair,
        SemanticChangeUnit,
        UnmatchedFunction,
        UnresolvedFunctionIdentity,
    )

logger = logging.getLogger("vdentify")

_COMPACT_EVIDENCE_BATCH_SIZE = 100


def _candidate_id(before_address: str, after_address: str) -> str:
    identity = f"{before_address}\0{after_address}".encode()
    return hashlib.sha256(identity).hexdigest()[:24]


_HUNK_SIDE_LABELS = {"-": "before: ", "+": "after: ", " ": "both: "}
_CHANGED_HUNK_LABELS = ("before: ", "after: ")
_ALL_HUNK_LABELS = ("before: ", "after: ", "both: ")


def _label_hunk_line(line: str) -> str:
    if line.startswith(("+++", "---")):
        return line
    label = _HUNK_SIDE_LABELS.get(line[:1])
    return f"{label}{line[1:]}" if label is not None else line


def _split_hunk_line(line: str) -> tuple[str, str]:
    for label in _ALL_HUNK_LABELS:
        if line.startswith(label):
            return label, line[len(label):]
    if not line.startswith(("+++", "---")):
        sign_label = _HUNK_SIDE_LABELS.get(line[:1])
        if sign_label is not None:
            return sign_label, line[1:]
    return "", line


def _is_changed_hunk_line(line: str) -> bool:
    """Return whether a hunk line belongs to exactly one side of the diff."""
    return _split_hunk_line(line)[0] in _CHANGED_HUNK_LABELS


def _hunk_fingerprint(hunk) -> str:
    if hunk.semantic_fingerprint:
        return str(hunk.semantic_fingerprint)
    # Old evidence may not carry the canonical CTree fingerprint. Hash its
    # changed text verbatim rather than guessing C syntax and grouping unrelated
    # operations. This conservative fallback may under-group, but cannot hide a
    # distinct change through an ad-hoc normalization rule.
    changed_lines = [line for line in hunk.lines if _is_changed_hunk_line(line)]
    encoded = json.dumps(changed_lines, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _representation_fingerprint(candidate: FunctionEvidencePair) -> str:
    payload = {
        "changed_evidence": sorted(candidate.changed_evidence),
        "before_assembly": (
            candidate.before.assembly_digest if candidate.before is not None else ""
        ),
        "after_assembly": (
            candidate.after.assembly_digest if candidate.after is not None else ""
        ),
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"),
    ).hexdigest()


def _attach_semantic_changes(
    candidates: list[FunctionEvidencePair],
) -> list[SemanticChangeUnit]:
    """Group repeated semantic edit shapes while preserving every local instance."""
    from vdentify.schemas.models import (
        SemanticChangeInstance,
        SemanticChangeUnit,
    )

    grouped: dict[
        tuple[str, str],
        list[SemanticChangeInstance],
    ] = defaultdict(list)
    for candidate in candidates:
        representations = sorted(set(candidate.changed_evidence))
        for hunk in candidate.structured_diff_hunks:
            grouped[("normalized_ctree", _hunk_fingerprint(hunk))].append(
                SemanticChangeInstance(
                    candidate_id=candidate.candidate_id,
                    before_start=hunk.before_start,
                    before_end=hunk.before_end,
                    after_start=hunk.after_start,
                    after_end=hunk.after_end,
                    representations=representations,
                ),
            )
        if (
            not candidate.structured_diff_hunks
            or candidate.has_more_structured_diff_hunks
        ):
            fingerprint = _representation_fingerprint(candidate)
            if candidate.has_more_structured_diff_hunks:
                fingerprint = hashlib.sha256(
                    f"{fingerprint}\0omitted-hunks\0{candidate.candidate_id}".encode(),
                ).hexdigest()
            grouped[("representation_delta", fingerprint)].append(
                SemanticChangeInstance(
                    candidate_id=candidate.candidate_id,
                    representations=representations,
                ),
            )

    units: list[SemanticChangeUnit] = []
    by_candidate: dict[str, list[SemanticChangeUnit]] = defaultdict(list)
    for (provenance, fingerprint), instances in sorted(grouped.items()):
        change_id = hashlib.sha256(
            f"{provenance}\0{fingerprint}".encode(),
        ).hexdigest()[:24]
        unit = SemanticChangeUnit(
            change_id=change_id,
            fingerprint=fingerprint,
            instances=instances,
            occurrence_count=len(instances),
            provenance=cast(
                "Literal['normalized_ctree', 'representation_delta']",
                provenance,
            ),
        )
        units.append(unit)
        for candidate_id in {instance.candidate_id for instance in instances}:
            local_instances = [
                instance for instance in instances if instance.candidate_id == candidate_id
            ]
            by_candidate[candidate_id].append(
                unit.model_copy(update={"instances": local_instances}),
            )

    for candidate in candidates:
        candidate.change_units = by_candidate.get(candidate.candidate_id, [])
    return units


def _request_has_selector(
    request: dict[str, str | float],
    *,
    role: str,
    selector: str,
) -> bool:
    """Return whether a compact-evidence request owns a failed selector."""
    selector_key = {
        "before": "before_function",
        "after": "after_function",
    }.get(role)
    if selector_key is None:
        return False
    return _canonical_address(request.get(selector_key)) == _canonical_address(selector)


def _collect_compact_evidence(
    batch_tool,
    requests: list[dict[str, str | float]],
) -> tuple[list[dict], list[UnresolvedFunctionIdentity]]:
    from vdentify.schemas.models import UnresolvedFunctionIdentity

    if not requests:
        return [], []
    collected: list[dict] = []
    unresolved: list[UnresolvedFunctionIdentity] = []
    for start in range(0, len(requests), _COMPACT_EVIDENCE_BATCH_SIZE):
        pending = requests[start : start + _COMPACT_EVIDENCE_BATCH_SIZE]
        while pending:
            payload = parse_json_payload(
                call_tool(
                    batch_tool,
                    candidates=pending,
                    hunk_offset=0,
                    hunk_limit=20,
                    context_lines=3,
                    hunk_line_limit=120,
                ),
            )
            if payload.get("status") == "success":
                collected.extend(cast("list[dict]", payload["candidates"]))
                break
            if payload.get("error_code") != "function_selector_not_found":
                raise RuntimeError(
                    payload.get("error", "Compact evidence collection failed"),
                )

            role = str(payload.get("role", ""))
            selector = str(payload.get("selector", ""))
            rejected = [
                request
                for request in pending
                if _request_has_selector(request, role=role, selector=selector)
            ]
            if not rejected:
                msg = (
                    "Compact evidence tool reported an unresolved selector that "
                    f"does not belong to the submitted batch: {role}={selector!r}"
                )
                raise RuntimeError(
                    msg,
                )
            logger.warning(
                "Skipping %d BinDiff candidate pair(s) because the %s selector "
                "has no internal CodeQL function: %s",
                len(rejected),
                role,
                selector,
            )
            identity_role: Literal["before", "after"]
            if role == "before":
                identity_role = "before"
            elif role == "after":
                identity_role = "after"
            else:
                msg = f"Compact evidence tool returned an invalid role: {role!r}"
                raise RuntimeError(
                    msg,
                )
            unresolved.extend(
                UnresolvedFunctionIdentity(
                    candidate_id=str(request["candidate_id"]),
                    role=identity_role,
                    selector=selector,
                )
                for request in rejected
            )
            pending = [
                request
                for request in pending
                if not _request_has_selector(request, role=role, selector=selector)
            ]
    return collected, unresolved


def build_deterministic_evidence_bundle(
    binql_tools: list,
    candidate_functions: list[CandidateFunction],
    unmatched_functions: list[UnmatchedFunction] | None = None,
) -> EvidenceBundle:
    """Collect compact evidence for functions backed by internal CodeQL entities.

    Matched pairs are collected in bounded query batches. BinExport and IDA can
    disagree about function identity, while unmatched entries can represent
    imports, PLT entries, and other external symbols. A pair remains in
    ``DiffCheckResult`` metadata but enters the evidence bundle only when every
    populated selector resolves to an internal CodeQL function.
    """
    from vdentify.schemas.models import EvidenceBundle

    batch_tool = next(
        (tool for tool in binql_tools if tool.name == "compare_function_evidence_batch"),
        None,
    )
    if batch_tool is None:
        msg = "compare_function_evidence_batch tool is required"
        raise RuntimeError(msg)

    requests: list[dict[str, str | float]] = [
        {
            "candidate_id": _candidate_id(
                candidate.primary_address,
                candidate.secondary_address,
            ),
            "before_function": candidate.primary_address,
            "after_function": candidate.secondary_address,
            "similarity": candidate.similarity,
            "confidence": candidate.confidence,
        }
        for candidate in candidate_functions
    ]
    collected_candidates, unresolved_identities = _collect_compact_evidence(
        batch_tool,
        requests,
    )

    for unmatched in unmatched_functions or []:
        before_address = unmatched.address if unmatched.binary == "vulnerable" else ""
        after_address = unmatched.address if unmatched.binary == "patched" else ""
        unmatched_request: dict[str, str | float] = {
            "candidate_id": _candidate_id(before_address, after_address),
            "before_function": before_address,
            "after_function": after_address,
            "similarity": 0.0,
            "confidence": 1.0,
        }
        unmatched_candidates, unmatched_unresolved = _collect_compact_evidence(
            batch_tool,
            [unmatched_request],
        )
        collected_candidates.extend(unmatched_candidates)
        unresolved_identities.extend(unmatched_unresolved)

    for payload in collected_candidates:
        for hunk in payload.get("structured_diff_hunks") or []:
            hunk["lines"] = [
                _label_hunk_line(line) for line in hunk.get("lines") or []
            ]

    if not collected_candidates:
        return EvidenceBundle(
            candidates=[],
            unresolved_identities=unresolved_identities,
        )

    collected = EvidenceBundle.model_validate({"candidates": collected_candidates})
    source_candidate_digest = hashlib.sha256(
        json.dumps(
            [
                candidate.model_dump(mode="json")
                for candidate in collected.candidates
            ],
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8"),
    ).hexdigest()
    semantic_noops = [
        candidate
        for candidate in collected.candidates
        if not candidate.changed_evidence
    ]
    changed_candidates = [
        candidate
        for candidate in collected.candidates
        if candidate.changed_evidence
    ]
    semantic_changes = _attach_semantic_changes(changed_candidates)
    if semantic_noops:
        logger.info(
            "Excluded %d semantic no-op candidates before LLM analysis",
            len(semantic_noops),
        )
    return EvidenceBundle(
        candidates=changed_candidates,
        semantic_noops=semantic_noops,
        source_candidate_digest=source_candidate_digest,
        unresolved_identities=unresolved_identities,
        semantic_changes=semantic_changes,
    )


def _canonical_address(value: object) -> str:
    """Normalize an address to lowercase hex for cross-source comparison."""
    try:
        return hex(int(str(value), 16))
    except (TypeError, ValueError):
        return str(value).strip().lower()


def _address_sort_key(value: object) -> tuple[int, str]:
    """Numeric-first ordering for addresses; non-numeric values sort last, by text."""
    text = str(value)
    try:
        return (int(text, 16), "")
    except (TypeError, ValueError):
        return (2**128, text)


def discover_frontier_functions(
    diff_tools: list,
    binql_tools: list,
    diff_path: str,
    vuln_export: str,
    patched_export: str,
    min_confidence: float,
    seed_addresses: list[str],
    unmatched_functions: list[UnmatchedFunction],
    visited_addresses: set[tuple[str, str]],
    max_new: int = 15,
) -> tuple[list[CandidateFunction], list[UnmatchedFunction]]:
    """Find changed functions to analyze in the next frontier-expansion round.

    Deterministic (no LLM). Selects two kinds of function, both of which carry a
    real before/after delta so they are never dropped as semantic no-ops:

    * changed matched functions that are one-hop call neighbours (in the before
      binary) of the supplied seed functions but were not in the initial frontier,
      discovered via the ``get_callers``/``get_callees`` MCP tools; and
    * functions that exist only in the patched binary (patched-only unmatched
      functions), which are strong 1-day signals for newly added checks.

    ``visited_addresses`` holds ``(role, canonical address)`` pairs already
    analysed, and selections are deduplicated against it. The role is part of the
    key because the two sides address independently: the neighbours ranked here
    are before-binary addresses while the patched-only entries are after-binary
    ones, and the two binaries of one project link at overlapping addresses. A
    flat set of addresses therefore let a before-side function at 0x1000 suppress
    an unrelated patched-only function at 0x1000 — a changed function dropped
    from the frontier, silently, for colliding with a different function.

    At most ``max_new`` functions are returned in total, ordered deterministically
    by address.
    """
    from vdentify.schemas.models import CandidateFunction
    from vdentify.tools.diff_builder import build_deterministic_candidate_seed_from_mcp

    if max_new <= 0:
        return [], []

    # Full set of changed matched functions, indexed by before-binary address.
    full_matched = build_deterministic_candidate_seed_from_mcp(
        diff_tools=diff_tools,
        diff_path=diff_path,
        vuln_export=vuln_export,
        patched_export=patched_export,
        count=None,
        min_confidence=min_confidence,
    )
    by_primary = {
        _canonical_address(cand.get("primary_address")): cand for cand in full_matched
    }

    tools_by_name = {tool.name: tool for tool in binql_tools}
    # get_callers/get_callees are guaranteed by the pre-flight check; a missing tool
    # or a failed query is a real error, not an empty frontier — surface it.
    for tool_name in ("get_callers", "get_callees"):
        if tool_name not in tools_by_name:
            msg = f"Frontier expansion requires the {tool_name!r} BinQL tool"
            raise RuntimeError(
                msg,
            )
    neighbor_relevance: dict[str, int] = defaultdict(int)
    for selector in seed_addresses:
        for tool_name in ("get_callers", "get_callees"):
            payload = parse_json_payload(
                call_tool(
                    tools_by_name[tool_name],
                    role="before",
                    function_name_or_address=selector,
                ),
            )
            if payload.get("status") != "success":
                msg = (
                    f"{tool_name}({selector!r}) failed during frontier expansion: "
                    f"{payload.get('error', 'unknown error')}"
                )
                raise RuntimeError(
                    msg,
                )
            for edge in payload.get("edges", []):
                for address in {
                    _canonical_address(edge.get("caller_address")),
                    _canonical_address(edge.get("callee_address")),
                }:
                    neighbor_relevance[address] += 1

    visited = {
        (str(role), _canonical_address(address))
        for role, address in visited_addresses
    }

    # Eligible changed matched neighbours, in numeric address order.
    eligible_matched: list[CandidateFunction] = []
    ranked_neighbors = sorted(
        neighbor_relevance,
        key=lambda address: (
            -neighbor_relevance[address],
            -float(by_primary.get(address, {}).get("confidence", 0.0)),
            _address_sort_key(address),
        ),
    )
    for address in ranked_neighbors:
        if ("before", address) in visited:
            continue
        cand = by_primary.get(address)
        if cand is None:
            continue
        visited.add(("before", address))
        visited.add(("after", _canonical_address(cand.get("secondary_address"))))
        eligible_matched.append(
            CandidateFunction(
                primary_name=cand.get("primary_name", "unknown"),
                primary_address=cand.get("primary_address", "0x0"),
                secondary_name=cand.get("secondary_name", "unknown"),
                secondary_address=cand.get("secondary_address", "0x0"),
                similarity=float(cand.get("similarity", 0.0)),
                confidence=float(cand.get("confidence", 0.0)),
            ),
        )

    # Eligible patched-only functions, in numeric address order.
    eligible_unmatched: list[UnmatchedFunction] = []
    for unmatched in sorted(
        (u for u in (unmatched_functions or []) if u.binary == "patched"),
        key=lambda u: _address_sort_key(u.address),
    ):
        address = _canonical_address(unmatched.address)
        if ("after", address) in visited:
            continue
        visited.add(("after", address))
        eligible_unmatched.append(unmatched)

    # Changed neighbors tied to a named obligation always outrank unrelated
    # patched-only entries. The latter only consume otherwise unused budget.
    candidate_functions = eligible_matched[:max_new]
    remaining = max_new - len(candidate_functions)
    new_unmatched = eligible_unmatched[:remaining]

    logger.info(
        "Frontier expansion discovered %d changed neighbours and %d patched-only "
        "functions",
        len(candidate_functions),
        len(new_unmatched),
    )
    return candidate_functions, new_unmatched


def resolve_unmatched_candidates(
    binql_tools: list,
    unmatched_functions: list[UnmatchedFunction],
) -> list[FunctionEvidencePair]:
    """Return the compact evidence for unmatched functions that resolve in CodeQL.

    ``list_unmatched_functions`` derives its addresses from BinExport/BinDiff, which
    can include entries that are not decompiled functions in the CodeQL database (PLT
    stubs, thunks, functions the extractor skipped). Each function is probed
    individually so one such address cannot abort a whole frontier round, and the
    resulting evidence is returned directly (no second batch query for the survivors).

    Resolution policy is implemented by ``build_deterministic_evidence_bundle`` so
    initial selection and frontier expansion use the same contract.
    """
    resolved: list[FunctionEvidencePair] = []
    for unmatched in unmatched_functions:
        bundle = build_deterministic_evidence_bundle(binql_tools, [], [unmatched])
        resolved.extend(bundle.candidates)
    return resolved


def call_tool(tool, **kwargs):
    """Call an MCP tool with INFO logging of tool name and arguments."""
    name = getattr(tool, "name", type(tool).__name__)
    # Abbreviate long arg values for readability
    log_args = {}
    for k, v in kwargs.items():
        s = str(v)
        log_args[k] = s if len(s) <= 120 else s[:117] + "..."
    logger.info("MCP call: %s(%s)", name, ", ".join(f"{k}={v}" for k, v in log_args.items()))
    return tool.run(**kwargs)


def parse_json_payload(raw: object) -> dict:
    """Parse JSON payloads returned by MCP/CrewAI tools.

    Some tool adapters return the JSON body wrapped in extra text or fenced code
    blocks. This helper extracts the first valid JSON object from the payload.
    """
    if isinstance(raw, dict):
        return raw

    if hasattr(raw, "content"):
        return parse_json_payload(raw.content)

    if isinstance(raw, (list, tuple)):
        for item in raw:
            try:
                return parse_json_payload(item)
            except (TypeError, ValueError, json.JSONDecodeError):
                continue
        msg = "Unable to parse JSON payload from tool output list"
        raise ValueError(msg)

    if not isinstance(raw, str):
        msg = f"Unsupported JSON payload type: {type(raw)!r}"
        raise TypeError(msg)

    text = raw.strip()
    if not text:
        msg = "Empty JSON payload"
        raise ValueError(msg)

    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        payload = None
    if isinstance(payload, dict):
        return payload

    fence_match = re.search(r"```(?:json)?\s*(.*?)```", text, re.DOTALL | re.IGNORECASE)
    if fence_match:
        return parse_json_payload(fence_match.group(1))

    decoder = json.JSONDecoder()
    for idx, char in enumerate(text):
        if char not in "{[":
            continue
        try:
            payload, _ = decoder.raw_decode(text[idx:])
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict):
            return payload

    msg = (
        f"Unable to locate JSON object in tool output ({len(text)} chars): "
        f"{text[:500]}"
    )
    raise ValueError(
        msg,
    )
