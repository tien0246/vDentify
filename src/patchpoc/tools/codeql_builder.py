"""Deterministic evidence gathering and frontier discovery for the analysis pipeline.

These helpers build the compact per-candidate evidence bundle, discover the
frontier-expansion candidates, and provide the shared MCP call/parse utilities.
All public functions are pure helpers with no side-effects beyond logging.
"""

from __future__ import annotations

import json
import hashlib
import logging
import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from patchpoc.schemas.models import (
        CandidateFunction,
        EvidenceBundle,
        FunctionEvidencePair,
        UnmatchedFunction,
    )

logger = logging.getLogger("patchpoc")


def _candidate_id(before_address: str, after_address: str) -> str:
    identity = f"{before_address}\0{after_address}".encode("utf-8")
    return hashlib.sha256(identity).hexdigest()[:24]


def build_deterministic_evidence_bundle(
    binql_tools: list,
    candidate_functions: list["CandidateFunction"],
    unmatched_functions: list["UnmatchedFunction"] | None = None,
) -> "EvidenceBundle":
    """Collect compact evidence for every candidate with one MCP batch call."""
    from patchpoc.schemas.models import EvidenceBundle

    batch_tool = next(
        (tool for tool in binql_tools if tool.name == "compare_function_evidence_batch"),
        None,
    )
    if batch_tool is None:
        raise RuntimeError("compare_function_evidence_batch tool is required")

    requests: list[dict[str, str | float]] = []
    for candidate in candidate_functions:
        requests.append({
            "candidate_id": _candidate_id(
                candidate.primary_address,
                candidate.secondary_address,
            ),
            "before_function": candidate.primary_address,
            "after_function": candidate.secondary_address,
            "similarity": candidate.similarity,
            "confidence": candidate.confidence,
        })
    for unmatched in unmatched_functions or []:
        before_address = unmatched.address if unmatched.binary == "vulnerable" else ""
        after_address = unmatched.address if unmatched.binary == "patched" else ""
        requests.append({
            "candidate_id": _candidate_id(before_address, after_address),
            "before_function": before_address,
            "after_function": after_address,
            "similarity": 0.0,
            "confidence": 1.0,
        })
    if not requests:
        return EvidenceBundle(candidates=[])

    payload = parse_json_payload(call_tool(
        batch_tool,
        candidates=requests,
        hunk_offset=0,
        hunk_limit=20,
        context_lines=3,
        hunk_line_limit=120,
    ))
    if payload.get("status") != "success":
        raise RuntimeError(payload.get("error", "Compact evidence collection failed"))
    collected = EvidenceBundle.model_validate({"candidates": payload["candidates"]})
    source_candidate_digest = hashlib.sha256(
        json.dumps(
            [
                candidate.model_dump(mode="json")
                for candidate in collected.candidates
            ],
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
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
    if semantic_noops:
        logger.info(
            "Excluded %d semantic no-op candidates before LLM analysis",
            len(semantic_noops),
        )
    return EvidenceBundle(
        candidates=changed_candidates,
        semantic_noops=semantic_noops,
        source_candidate_digest=source_candidate_digest,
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
    unmatched_functions: list["UnmatchedFunction"],
    visited_addresses: set[str],
    max_new: int = 15,
) -> tuple[list["CandidateFunction"], list["UnmatchedFunction"]]:
    """Find changed functions to analyze in the next frontier-expansion round.

    Deterministic (no LLM). Selects two kinds of function, both of which carry a
    real before/after delta so they are never dropped as semantic no-ops:

    * changed matched functions that are one-hop call neighbours (in the before
      binary) of the supplied seed functions but were not in the initial frontier,
      discovered via the ``get_callers``/``get_callees`` MCP tools; and
    * functions that exist only in the patched binary (patched-only unmatched
      functions), which are strong 1-day signals for newly added checks.

    ``visited_addresses`` holds canonical addresses already analysed; selections are
    deduplicated against it. At most ``max_new`` functions are returned in total,
    ordered deterministically by address.
    """
    from patchpoc.tools.diff_builder import build_deterministic_candidate_seed_from_mcp
    from patchpoc.schemas.models import CandidateFunction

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
            raise RuntimeError(
                f"Frontier expansion requires the {tool_name!r} BinQL tool"
            )
    neighbor_addresses: set[str] = set()
    for selector in seed_addresses:
        for tool_name in ("get_callers", "get_callees"):
            payload = parse_json_payload(
                call_tool(
                    tools_by_name[tool_name],
                    role="before",
                    function_name_or_address=selector,
                )
            )
            if payload.get("status") != "success":
                raise RuntimeError(
                    f"{tool_name}({selector!r}) failed during frontier expansion: "
                    f"{payload.get('error', 'unknown error')}"
                )
            for edge in payload.get("edges", []):
                neighbor_addresses.add(_canonical_address(edge.get("caller_address")))
                neighbor_addresses.add(_canonical_address(edge.get("callee_address")))

    visited = {_canonical_address(address) for address in visited_addresses}

    # Eligible changed matched neighbours, in numeric address order.
    eligible_matched: list[CandidateFunction] = []
    for address in sorted(neighbor_addresses, key=_address_sort_key):
        if address in visited:
            continue
        cand = by_primary.get(address)
        if cand is None:
            continue
        visited.add(address)
        eligible_matched.append(
            CandidateFunction(
                primary_name=cand.get("primary_name", "unknown"),
                primary_address=cand.get("primary_address", "0x0"),
                secondary_name=cand.get("secondary_name", "unknown"),
                secondary_address=cand.get("secondary_address", "0x0"),
                similarity=float(cand.get("similarity", 0.0)),
                confidence=float(cand.get("confidence", 0.0)),
            )
        )

    # Eligible patched-only functions, in numeric address order.
    eligible_unmatched: list[UnmatchedFunction] = []
    for unmatched in sorted(
        (u for u in (unmatched_functions or []) if u.binary == "patched"),
        key=lambda u: _address_sort_key(u.address),
    ):
        address = _canonical_address(unmatched.address)
        if address in visited:
            continue
        visited.add(address)
        eligible_unmatched.append(unmatched)

    # Fill the shared budget by alternating between the two sources so a large set of
    # matched neighbours cannot starve patched-only functions (or vice versa).
    candidate_functions: list[CandidateFunction] = []
    new_unmatched: list[UnmatchedFunction] = []
    matched_index = unmatched_index = 0
    while len(candidate_functions) + len(new_unmatched) < max_new and (
        matched_index < len(eligible_matched) or unmatched_index < len(eligible_unmatched)
    ):
        if matched_index < len(eligible_matched):
            candidate_functions.append(eligible_matched[matched_index])
            matched_index += 1
            if len(candidate_functions) + len(new_unmatched) >= max_new:
                break
        if unmatched_index < len(eligible_unmatched):
            new_unmatched.append(eligible_unmatched[unmatched_index])
            unmatched_index += 1

    logger.info(
        "Frontier expansion discovered %d changed neighbours and %d patched-only "
        "functions",
        len(candidate_functions),
        len(new_unmatched),
    )
    return candidate_functions, new_unmatched


def resolve_unmatched_candidates(
    binql_tools: list,
    unmatched_functions: list["UnmatchedFunction"],
) -> list["FunctionEvidencePair"]:
    """Return the compact evidence for unmatched functions that resolve in CodeQL.

    ``list_unmatched_functions`` derives its addresses from BinExport/BinDiff, which
    can include entries that are not decompiled functions in the CodeQL database (PLT
    stubs, thunks, functions the extractor skipped). Each function is probed
    individually so one such address cannot abort a whole frontier round, and the
    resulting evidence is returned directly (no second batch query for the survivors).

    Only a genuine "selector not found" is treated as unresolvable and skipped; any
    other failure (MCP transport, CodeQL error, ambiguous resolution) is re-raised so
    it is surfaced rather than silently mistaken for an absent function.
    """
    resolved: list[FunctionEvidencePair] = []
    for unmatched in unmatched_functions:
        try:
            bundle = build_deterministic_evidence_bundle(binql_tools, [], [unmatched])
        except RuntimeError as error:
            if "selector not found" in str(error):
                logger.info(
                    "Frontier expansion: skipping unresolvable %s function %s@%s",
                    unmatched.binary,
                    unmatched.name,
                    unmatched.address,
                )
                continue
            raise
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
        return parse_json_payload(getattr(raw, "content"))

    if isinstance(raw, (list, tuple)):
        for item in raw:
            try:
                return parse_json_payload(item)
            except (TypeError, ValueError, json.JSONDecodeError):
                continue
        raise ValueError("Unable to parse JSON payload from tool output list")

    if not isinstance(raw, str):
        raise TypeError(f"Unsupported JSON payload type: {type(raw)!r}")

    text = raw.strip()
    if not text:
        raise ValueError("Empty JSON payload")

    try:
        payload = json.loads(text)
        if not isinstance(payload, dict):
            raise ValueError("Expected JSON object payload")
        return payload
    except (TypeError, ValueError, json.JSONDecodeError):
        pass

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

    raise ValueError(
        f"Unable to locate JSON object in tool output ({len(text)} chars): "
        f"{text[:500]}"
    )
