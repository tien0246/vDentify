"""The compact-evidence tool's hunk field names must reach the pipeline schema.

The ``compare_function_evidence_batch`` tool returns the paired pseudocode diff as
``pseudocode_diff_hunks`` / ``has_more_pseudocode_diff_hunks``, while the pipeline
reads ``structured_diff_hunks`` / ``has_more_structured_diff_hunks``. Validating the
payload under the pipeline's names alone silently produced an empty hunk list, so
every candidate reached the analyst with no code diff at all and only callee and
string deltas to reason from. These pin the alias in both directions.
"""

from __future__ import annotations

from vdentify.schemas.models import EvidenceBundle, FunctionEvidencePair

_HUNK = {
    "before_start": 10,
    "before_end": 14,
    "after_start": 10,
    "after_end": 15,
    "lines": ["before:   l <= i - (m + 1)", "after:   l <= i - (str + 1)"],
    "truncated": False,
    "label": "D1",
}


def _payload(**overrides) -> dict:
    payload = {
        "candidate_id": "candidate-1",
        "similarity": 0.84,
        "confidence": 0.96,
        "pseudocode_diff_hunks": [_HUNK],
        "has_more_pseudocode_diff_hunks": True,
    }
    payload.update(overrides)
    return payload


def test_tool_hunk_field_names_populate_the_pipeline_fields():
    candidate = FunctionEvidencePair.model_validate(_payload())

    assert len(candidate.pseudocode_diff_hunks) == 1
    assert candidate.has_more_pseudocode_diff_hunks is True
    hunk = candidate.pseudocode_diff_hunks[0]
    assert hunk.label == "D1"
    assert hunk.lines[1] == "after:   l <= i - (str + 1)"


def test_the_previous_field_names_still_validate():
    candidate = FunctionEvidencePair.model_validate(
        _payload(
            structured_diff_hunks=[_HUNK],
            has_more_structured_diff_hunks=True,
        ),
    )

    assert len(candidate.pseudocode_diff_hunks) == 1
    assert candidate.has_more_pseudocode_diff_hunks is True


def test_construction_by_field_name_is_unaffected():
    candidate = FunctionEvidencePair(
        candidate_id="candidate-2",
        similarity=0.5,
        confidence=0.5,
        structured_diff_hunks=[],
    )

    assert candidate.pseudocode_diff_hunks == []


def test_a_collected_bundle_keeps_the_tool_supplied_hunks():
    bundle = EvidenceBundle.model_validate({"candidates": [_payload()]})

    assert len(bundle.candidates[0].pseudocode_diff_hunks) == 1


def test_declaration_only_lines_leave_the_hunk_view():
    """Hex-Rays renumbers locals when the compiler adds temporaries.

    An unchanged body therefore still yields a declaration block that differs line by
    line. One measured candidate spent its whole hunk budget on that block, reached no
    changed statement, and the round concluded the change was a variable rename. The
    test is the line's syntactic form, so nothing about which symbols appear in a
    particular build enters it; declared types stay available through type_context.
    """
    from vdentify.agents.crew import _significant_hunk_lines

    kept = _significant_hunk_lines([
        "before:   char v4; // r11",
        "after:   char v18; // r14",
        "before:   _QWORD v13[2]; // BYREF",
        "both:   memcpy(v2, src, n);",
        "after:   if ( v31 <= j - (v18 + 1) )",
    ])

    assert kept == [
        "both:   memcpy(v2, src, n);",
        "after:   if ( v31 <= j - (v18 + 1) )",
    ]


def test_a_fetched_body_is_passed_through_unchanged():
    """A body is read for what it computes, so nothing is filtered out of it."""
    from vdentify.agents.crew import _labelled_evidence_context
    from vdentify.schemas.models import EvidenceRequest, FunctionEvidencePair, TargetedEvidence

    code = "1\tint parse(char *dest)\n2\t  char v4;\n3\t  memcpy(dest, src, n);\n"
    candidate = FunctionEvidencePair(
        candidate_id="candidate-1",
        similarity=0.5,
        confidence=0.5,
        targeted_evidence=[
            TargetedEvidence(
                request=EvidenceRequest(
                    kind="pseudocode",
                    role="before",
                    function_name_or_address="sub_1",
                    reason="Body evidence for the changed function.",
                ),
                payload={"status": "success", "code": code},
            ),
        ],
    )

    context = _labelled_evidence_context(candidate)

    assert context["targeted_evidence"][0]["payload"]["code"] == code
