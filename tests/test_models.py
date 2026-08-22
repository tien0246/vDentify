"""Tests for Pydantic output models."""

import pytest
from pydantic import ValidationError

from vdentify.schemas.models import (
    CandidateFunction,
    CandidateInvestigation,
    DiffCheckResult,
    PatchDescription,
    SeverityLevel,
    StaticEvidenceStep,
    VulnAnalysisResult,
    VulnerabilityFinding,
    VulnerabilityReport,
    VulnerabilityReportEntry,
    WeaknessHypothesis,
)


def test_candidate_investigation_normalizes_cwe_hypotheses():
    investigation = CandidateInvestigation(
        candidate_id="candidate-1",
        analyses=[],
        weakness_hypotheses=[
            WeaknessHypothesis(
                evidence_status="supported",
                claim=(
                    "The changed operation consumes a caller-supplied state without "
                    "validating its domain."
                ),
                candidate_cwe_ids=["cwe-020", "CWE-20", "CWE-703"],
                evidence=["before-code-evidence"],
            ),
        ],
        conclusion="supported",
    )

    assert investigation.weakness_hypotheses[0].candidate_cwe_ids == [
        "CWE-20",
        "CWE-703",
    ]


def _hypothesis() -> WeaknessHypothesis:
    return WeaknessHypothesis(
        evidence_status="supported",
        claim=(
            "The changed operation consumes a caller-supplied state without "
            "validating its domain."
        ),
        candidate_cwe_ids=["CWE-20"],
        evidence=["before-code-evidence"],
    )


def _established_hypothesis() -> WeaknessHypothesis:
    """A hypothesis whose evidence is complete enough to classify a finding."""
    return _hypothesis().model_copy(update={"evidence_status": "supported"})


def test_a_complete_hypothesis_with_nothing_left_to_ask_is_supported():
    investigation = CandidateInvestigation(
        candidate_id="candidate-1",
        analyses=[],
        weakness_hypotheses=[_established_hypothesis()],
        conclusion="unresolved",
    )

    assert investigation.conclusion == "supported"


def test_a_complete_but_unresolved_hypothesis_is_not_promoted_when_requests_end():
    hypothesis = _established_hypothesis().model_copy(
        update={"evidence_status": "unresolved"},
    )

    investigation = CandidateInvestigation(
        candidate_id="candidate-1",
        analyses=[],
        weakness_hypotheses=[hypothesis],
        evidence_requests=[],
    )

    assert investigation.conclusion == "unresolved"


def test_candidate_assessment_schema_has_no_bug_class_examples():
    import json

    from vdentify.schemas.models import CandidateAssessment

    schema = json.dumps(CandidateAssessment.model_json_schema())
    assert "CWE-120" not in schema
    assert "memcpy" not in schema
    assert "Use-After-Free" not in schema
    assert '"evidence_id"' not in schema
    assert '"evidence_ids"' not in schema
    assert '"conclusion_evidence_ids"' not in schema


def test_investigation_schema_hides_internal_ledger_fields():
    import json

    schema = json.dumps(CandidateInvestigation.model_json_schema())

    assert '"action"' not in schema
    assert '"supersedes"' not in schema
    assert '"change_ids"' not in schema
    assert '"change_coverage"' not in schema
    assert '"evidence_ids"' not in schema
    assert '"conclusion_evidence_ids"' not in schema


def test_classification_schema_excludes_what_the_investigation_already_decided():
    """The classifier contributes findings and taxonomy decisions, nothing else.

    Returning a whole CandidateAssessment meant restating the analyses,
    hypotheses, and conclusion that the pipeline then overwrote from the
    investigation — pure schema surface, and an invitation to reword an evidence
    decision that was not the classifier's to make.
    """
    from vdentify.schemas.models import CandidateClassification

    properties = set(CandidateClassification.model_json_schema()["properties"])

    assert properties == {
        "findings",
        "cwe_adjudications",
    }


def test_hypothesis_contract_has_no_cross_session_action():
    """One investigation result has no propose/support/refute revision ledger."""
    from vdentify.schemas.models import HypothesisRevision

    assert "action" not in HypothesisRevision.model_fields
    assert "supersedes" not in HypothesisRevision.model_fields


class TestCandidateFunction:
    def test_valid(self):
        cf = CandidateFunction(
            primary_name="vulnerable_func",
            primary_address="0x401000",
            secondary_name="patched_func",
            secondary_address="0x401000",
            similarity=0.85,
            confidence=0.95,
        )
        assert cf.primary_name == "vulnerable_func"
        assert cf.similarity == 0.85

    def test_serialization(self):
        cf = CandidateFunction(
            primary_name="f",
            primary_address="0x0",
            secondary_name="f",
            secondary_address="0x0",
            similarity=0.0,
            confidence=1.0,
        )
        data = cf.model_dump()
        assert data["primary_name"] == "f"
        assert isinstance(data["similarity"], float)


class TestDiffCheckResult:
    def test_empty_candidates(self):
        result = DiffCheckResult(
            total_functions=100,
            candidate_functions=[],
            summary="No changes found",
        )
        assert result.total_functions == 100
        assert len(result.candidate_functions) == 0

    def test_with_candidates(self):
        result = DiffCheckResult(
            total_functions=50,
            candidate_functions=[
                CandidateFunction(
                    primary_name="parse_input",
                    primary_address="0x4010a0",
                    secondary_name="parse_input",
                    secondary_address="0x4010b0",
                    similarity=0.72,
                    confidence=0.98,
                ),
            ],
            summary="1 candidate function identified",
        )
        assert len(result.candidate_functions) == 1
        assert result.candidate_functions[0].similarity == 0.72

    def test_unmatched_defaults_empty(self):
        result = DiffCheckResult(
            total_functions=10,
            candidate_functions=[],
            summary="test",
        )
        assert result.unmatched_functions == []

    def test_with_unmatched_functions(self):
        from vdentify.schemas.models import UnmatchedFunction
        result = DiffCheckResult(
            total_functions=10,
            candidate_functions=[],
            unmatched_functions=[
                UnmatchedFunction(name="new_security_check", address="0x405000", binary="patched"),
                UnmatchedFunction(name="old_unsafe_fn", address="0x404000", binary="vulnerable"),
            ],
            summary="2 unmatched functions found",
        )
        assert len(result.unmatched_functions) == 2
        assert result.unmatched_functions[0].binary == "patched"
        assert result.unmatched_functions[1].binary == "vulnerable"


class TestSeverityLevel:
    def test_values(self):
        assert SeverityLevel.CRITICAL == "critical"
        assert SeverityLevel.HIGH == "high"
        assert SeverityLevel.MEDIUM == "medium"
        assert SeverityLevel.LOW == "low"
        assert SeverityLevel.INFO == "info"


class TestVulnerabilityFinding:
    def test_valid_finding(self):
        finding = VulnerabilityFinding(
            function_name="parse_packet",
            function_address="0x401500",
            vulnerability_type="Buffer Overflow",
            cwe_id="CWE-120",
            root_cause="Missing length validation on user input",
            severity=SeverityLevel.HIGH,
            exploitability="Remote code execution via crafted network packet",
            attack_vectors=["Network", "Adjacent Network"],
            confidence=0.92,
        )
        assert finding.severity == SeverityLevel.HIGH
        assert len(finding.attack_vectors) == 2


    def test_local_temporal_finding_uses_ordered_evidence(self):
        finding = VulnerabilityFinding(
            function_name="parse_object",
            function_address="0x401500",
            vulnerability_type="Use-After-Free",
            cwe_id="CWE-416",
            root_cause="The object is not rooted while allocation can trigger collection.",
            severity=SeverityLevel.HIGH,
            exploitability="A collected object can be dereferenced by the parser.",
            attack_vectors=["Crafted parser input"],
            confidence=0.9,
            ordered_evidence=[
                StaticEvidenceStep(
                    role="before",
                    function_name="parse_object",
                    function_address="0x401500",
                    kind="allocation",
                    evidence_id="before-reference",
                    description="The parser allocates and retains the managed object.",
                ),
                StaticEvidenceStep(
                    role="after",
                    function_name="parse_object",
                    function_address="0x401520",
                    kind="lifetime",
                    evidence_id="after-reference",
                    description="The patch roots the object across the parser lifetime.",
                ),
            ],
        )

        assert finding.call_chain == []

    def test_source_and_sink_are_not_forced_to_call_chain_endpoints(self):
        finding = VulnerabilityFinding(
            function_name="parse_object",
            function_address="0x401500",
            vulnerability_type="Use-After-Free",
            cwe_id="CWE-416",
            root_cause="A managed object can be collected while parsing continues.",
            severity=SeverityLevel.HIGH,
            exploitability="A later parser dereference can access released storage.",
            attack_vectors=["Crafted parser input"],
            confidence=0.7,
            source_function="load_buffer",
            sink_function="collector",
            call_chain=["protected_parse", "parse_object"],
        )

        assert finding.source_function == "load_buffer"
        assert finding.sink_function == "collector"

    def test_confidence_bounds(self):
        with pytest.raises(ValidationError):
            VulnerabilityFinding(
                function_name="f",
                function_address="0x0",
                vulnerability_type="t",
                cwe_id="CWE-0",
                root_cause="r",
                severity=SeverityLevel.LOW,
                exploitability="e",
                attack_vectors=[],
                confidence=1.5,  # out of range
            )


class TestVulnerabilityReport:
    def test_model_facing_schema_excludes_deterministic_fields(self):
        properties = VulnerabilityReport.model_json_schema()["properties"]

        assert "analysis_diagnostics" not in properties
        assert "analysis_quality" not in properties

    def test_full_report(self):
        report = VulnerabilityReport(
            executive_summary="1 high-severity vulnerability found in parse_packet",
            binary_info="ELF x86_64, dynamically linked",
            total_findings=1,
            findings=[
                VulnerabilityReportEntry(
                    function_name="parse_packet",
                    function_address="0x401500",
                    vulnerability_type="Buffer Overflow",
                    cwe_id="CWE-120",
                    root_cause="Missing bounds check on input buffer length",
                    patch_description=PatchDescription(
                        what_changed="Added length validation before memcpy",
                        how_it_fixes="Ensures copy size never exceeds buffer capacity",
                    ),
                    severity=SeverityLevel.HIGH,
                    exploitability="Remote code execution via crafted packet",
                    attack_vectors=["Network"],
                ),
            ],
            overall_risk_assessment="High risk - remote code execution possible",
            recommendations=["Update to patched version immediately"],
        )
        assert report.total_findings == 1
        assert report.findings[0].cwe_id == "CWE-120"
        assert len(report.recommendations) == 1

    def test_empty_report(self):
        report = VulnerabilityReport(
            executive_summary="No vulnerabilities found",
            binary_info="ELF x86_64",
            total_findings=0,
            findings=[],
            overall_risk_assessment="Low risk",
        )
        assert report.total_findings == 0
        assert report.recommendations == []

    def test_json_roundtrip(self):
        report = VulnerabilityReport(
            executive_summary="Test",
            binary_info="Test binary",
            total_findings=0,
            findings=[],
            overall_risk_assessment="None",
        )
        json_str = report.model_dump_json()
        restored = VulnerabilityReport.model_validate_json(json_str)
        assert restored.executive_summary == "Test"


class TestVulnAnalysisResult:
    def test_empty_findings(self):
        result = VulnAnalysisResult(findings=[])
        assert result.findings == []

    def test_with_findings(self):
        result = VulnAnalysisResult(
            findings=[
                VulnerabilityFinding(
                    function_name="process",
                    function_address="0x3000",
                    vulnerability_type="Use-After-Free",
                    cwe_id="CWE-416",
                    root_cause="Object freed then accessed via dangling pointer",
                    severity=SeverityLevel.CRITICAL,
                    exploitability="Remote code execution",
                    attack_vectors=["Network"],
                    confidence=0.95,
                ),
            ],
        )
        assert len(result.findings) == 1
        assert result.findings[0].severity == SeverityLevel.CRITICAL


class TestPatchDescription:
    def test_basic(self):
        pd = PatchDescription(
            what_changed="Added null check before dereference",
            how_it_fixes="Prevents null pointer dereference crash",
        )
        assert "null check" in pd.what_changed

    def test_json_roundtrip(self):
        pd = PatchDescription(what_changed="a", how_it_fixes="b")
        restored = PatchDescription.model_validate_json(pd.model_dump_json())
        assert restored.what_changed == "a"


class TestVulnerabilityReportEntry:
    def test_valid_entry(self):
        entry = VulnerabilityReportEntry(
            function_name="fn",
            function_address="0x0",
            vulnerability_type="Integer Overflow",
            cwe_id="CWE-190",
            root_cause="Unchecked multiplication",
            patch_description=PatchDescription(
                what_changed="Added overflow check",
                how_it_fixes="Returns error on overflow",
            ),
            severity=SeverityLevel.MEDIUM,
            exploitability="DoS via crafted input",
            attack_vectors=["Local"],
        )
        assert entry.severity == SeverityLevel.MEDIUM


class TestFieldValidation:
    """Tests for field validators added to schemas."""

    def test_invalid_cwe_format_finding(self):
        """CWE ID must match CWE-NNN pattern."""
        with pytest.raises(Exception, match="CWE"):
            VulnerabilityFinding(
                function_name="fn",
                function_address="0x0",
                vulnerability_type="Buffer Overflow",
                cwe_id="120",  # missing CWE- prefix
                root_cause="Missing bounds check on buffer input",
                severity=SeverityLevel.HIGH,
                exploitability="Remote code execution possible",
                attack_vectors=["Network"],
                confidence=0.9,
            )

    def test_invalid_cwe_text(self):
        with pytest.raises(Exception, match="CWE"):
            VulnerabilityFinding(
                function_name="fn",
                function_address="0x0",
                vulnerability_type="Buffer Overflow",
                cwe_id="CWE-abc",  # non-numeric
                root_cause="Missing bounds check on buffer input",
                severity=SeverityLevel.HIGH,
                exploitability="Remote code execution possible",
                attack_vectors=["Network"],
                confidence=0.9,
            )

    def test_valid_cwe_formats(self):
        """Various valid CWE formats should be accepted."""
        for cwe in ("CWE-1", "CWE-120", "CWE-1234", "CWE-99999"):
            f = VulnerabilityFinding(
                function_name="fn",
                function_address="0x0",
                vulnerability_type="Buffer Overflow",
                cwe_id=cwe,
                root_cause="Missing bounds check on buffer input",
                severity=SeverityLevel.LOW,
                exploitability="Denial of service via crash",
                attack_vectors=["Local"],
                confidence=0.5,
            )
            assert f.cwe_id == cwe

    def test_root_cause_too_short(self):
        with pytest.raises(ValidationError):
            VulnerabilityFinding(
                function_name="fn",
                function_address="0x0",
                vulnerability_type="Buffer Overflow",
                cwe_id="CWE-120",
                root_cause="short",  # < 10 chars
                severity=SeverityLevel.HIGH,
                exploitability="Remote code execution possible",
                attack_vectors=["Network"],
                confidence=0.9,
            )

    def test_empty_attack_vectors_preserve_static_uncertainty(self):
        finding = VulnerabilityFinding(
            function_name="fn",
            function_address="0x0",
            vulnerability_type="Buffer Overflow",
            cwe_id="CWE-120",
            root_cause="Missing bounds check on buffer input",
            severity=SeverityLevel.HIGH,
            exploitability="Not established from available static evidence.",
            attack_vectors=[],
            confidence=0.9,
        )
        assert finding.attack_vectors == []

    def test_similarity_bounds(self):
        with pytest.raises(ValidationError):
            CandidateFunction(
                primary_name="f",
                primary_address="0x0",
                secondary_name="f",
                secondary_address="0x0",
                similarity=1.5,  # > 1.0
                confidence=0.8,
            )

    def test_report_entry_cwe_validated(self):
        """VulnerabilityReportEntry also validates CWE."""
        with pytest.raises(Exception, match="CWE"):
            VulnerabilityReportEntry(
                function_name="fn",
                function_address="0x0",
                vulnerability_type="Buffer Overflow",
                cwe_id="INVALID",
                root_cause="Missing bounds check on buffer input",
                patch_description=PatchDescription(
                    what_changed="Added check",
                    how_it_fixes="Prevents overflow",
                ),
                severity=SeverityLevel.HIGH,
                exploitability="Remote code execution possible",
                attack_vectors=["Network"],
            )


# ── CWE causal chain ─────────────────────────────────────────────────


def _chain_adjudication(**overrides):
    """An adjudication classifying three layers of one established causal chain."""
    from vdentify.schemas.models import CweAdjudication, CweChainLink

    base = {
        "hypothesis_label": "H1",
        "decision": "selected",
        "selected_cwe_id": "CWE-122",
        "cwe_chain": [
            CweChainLink(
                role="root_cause",
                cwe_id="CWE-1284",
                rationale="Repeated modifiers are accepted without a quantity check.",
            ),
            CweChainLink(
                role="intermediate",
                cwe_id="CWE-131",
                rationale="Buffer size and write cursor account for them differently.",
            ),
            CweChainLink(
                role="impact",
                cwe_id="CWE-122",
                rationale="The resulting write exceeds the heap-backed rule buffer.",
            ),
        ],
        "rationale": "The chain runs from unchecked quantity to a heap write past the extent.",
    }
    base.update(overrides)
    return CweAdjudication(**base)


def test_an_adjudication_records_each_layer_of_one_causal_chain():
    """Collapsing a chain into one record throws away layers the run established.

    A run that established an unchecked modifier count, an inconsistent size
    calculation, and a heap write past the extent has three distinct weakness
    semantics. Reporting only one of them loses the other two.
    """
    adjudication = _chain_adjudication()

    assert [link.role for link in adjudication.cwe_chain] == [
        "root_cause",
        "intermediate",
        "impact",
    ]
    assert [link.cwe_id for link in adjudication.cwe_chain] == [
        "CWE-1284",
        "CWE-131",
        "CWE-122",
    ]


def test_a_selected_adjudication_requires_a_valid_cwe():
    from vdentify.schemas.models import CweAdjudication

    with pytest.raises(ValidationError, match="valid CWE-NNN"):
        CweAdjudication(
            hypothesis_label="H1",
            decision="selected",
            selected_cwe_id="",
            rationale="The weakness mechanism has a selected taxonomy identity.",
        )


@pytest.mark.parametrize("decision", ["insufficient_evidence", "taxonomy_gap"])
def test_a_non_selected_adjudication_uses_null(decision):
    from vdentify.schemas.models import CweAdjudication

    adjudication = CweAdjudication(
        hypothesis_label="H1",
        decision=decision,
        selected_cwe_id=None,
        rationale="The available evidence does not permit a selected taxonomy record.",
    )

    assert adjudication.selected_cwe_id is None


def test_a_non_selected_adjudication_cannot_carry_a_cwe_chain():
    from vdentify.schemas.models import CweAdjudication, CweChainLink

    with pytest.raises(ValidationError, match="cannot carry a CWE chain"):
        CweAdjudication(
            hypothesis_label="H1",
            decision="insufficient_evidence",
            selected_cwe_id=None,
            cwe_chain=[
                CweChainLink(
                    role="impact",
                    cwe_id="CWE-787",
                    causal_step_indexes=[1],
                    rationale="The proposed write would exceed the destination extent.",
                ),
            ],
            rationale="The allocation extent needed to prove the weakness is unresolved.",
        )


def test_the_impact_link_is_the_selected_record():
    """``selected_cwe_id`` is the most downstream demonstrated weakness.

    A chain naming one impact and a headline record naming another would report a
    weakness the chain never reached.
    """
    with pytest.raises(ValidationError, match="selected"):
        _chain_adjudication(selected_cwe_id="CWE-787")


def test_a_chain_layer_is_not_a_rejected_alternative():
    """A root cause is an earlier weakness, not a reading that lost.

    ``rejected_cwe_ids`` records alternative interpretations of one causal layer.
    Listing a link there says the run both reported and dismissed it.
    """
    with pytest.raises(ValidationError, match="rejected"):
        _chain_adjudication(rejected_cwe_ids=["CWE-1284"])


def test_a_chain_runs_from_root_cause_toward_impact():
    """The link order is the causal order, so an impact cannot precede its root."""
    from vdentify.schemas.models import CweChainLink

    reversed_links = [
        CweChainLink(
            role="impact",
            cwe_id="CWE-122",
            causal_step_indexes=[3],
            rationale="The resulting write exceeds the heap-backed rule buffer.",
        ),
        CweChainLink(
            role="root_cause",
            cwe_id="CWE-1284",
            causal_step_indexes=[0],
            rationale="Repeated modifiers are accepted without a quantity check.",
        ),
    ]

    with pytest.raises(ValidationError, match="root cause toward impact"):
        _chain_adjudication(cwe_chain=reversed_links)


def test_one_record_cannot_hold_two_places_in_the_chain():
    """A CWE appearing twice describes one weakness as two causal layers."""
    from vdentify.schemas.models import CweChainLink

    duplicated = [
        CweChainLink(
            role="root_cause",
            cwe_id="CWE-122",
            causal_step_indexes=[0],
            rationale="Repeated modifiers are accepted without a quantity check.",
        ),
        CweChainLink(
            role="impact",
            cwe_id="CWE-122",
            causal_step_indexes=[3],
            rationale="The resulting write exceeds the heap-backed rule buffer.",
        ),
    ]

    with pytest.raises(ValidationError, match="once"):
        _chain_adjudication(cwe_chain=duplicated)


def test_a_chain_without_an_impact_selects_its_final_layer():
    """Semantic roles are optional positions, not required slots."""
    from vdentify.schemas.models import CweChainLink

    rootless = [
        CweChainLink(
            role="root_cause",
            cwe_id="CWE-1284",
            causal_step_indexes=[0],
            rationale="Repeated modifiers are accepted without a quantity check.",
        ),
    ]

    adjudication = _chain_adjudication(
        selected_cwe_id="CWE-1284",
        cwe_chain=rootless,
    )

    assert adjudication.cwe_chain[-1].cwe_id == adjudication.selected_cwe_id


def test_an_adjudication_without_a_chain_stays_valid():
    """A single-layer weakness needs no invented root cause."""
    from vdentify.schemas.models import CweAdjudication

    adjudication = CweAdjudication(
        hypothesis_label="H1",
        selected_cwe_id="CWE-416",
        rationale="The reclaimed object is used again through the recorded reference.",
    )

    assert adjudication.cwe_chain == []


def test_a_lone_evidence_string_is_read_as_one_item():
    """A shape a measured run actually sent.

    One investigation sent its single evidence line as a string rather than a one-item
    list. Refusing it discarded the line and everything reasoned from it over a bracket,
    and spent a whole re-prompt to restate what the payload already carried.
    """
    from vdentify.schemas.models import WeaknessHypothesis

    hypothesis = WeaknessHypothesis.model_validate({
        "claim": "Before pseudocode places both releases outside the state guard.",
        "evidence": "Before sub_10890 lines 32-33 place both frees outside if (!v4).",
        "evidence_status": "unresolved",
    })

    assert hypothesis.evidence == [
        "Before sub_10890 lines 32-33 place both frees outside if (!v4).",
    ]


def test_an_absent_evidence_status_is_refused_rather_than_invented():
    """A finding about the evidence is the analyst's to make, not the schema's.

    This used to read an absent status as ``unresolved`` on the reasoning that the
    weaker value promotes nothing. It promotes nothing, but it still states a
    conclusion about the evidence and attributes it to a stage that never reached one,
    and every consumer downstream reads it as the analyst's own answer. Refusing costs
    one re-prompt and gets the stage to say what it found.
    """
    import pytest
    from pydantic import ValidationError

    from vdentify.schemas.models import WeaknessHypothesis

    with pytest.raises(ValidationError, match="evidence_status"):
        WeaknessHypothesis.model_validate({
            "claim": "The decoded length is not bounded by the destination extent.",
            "evidence": ["line 31", "line 32"],
        })


def test_a_supported_hypothesis_keeps_its_status_while_naming_a_gap():
    """An exploitability gap belongs in missing and does not unmake the finding.

    The investigation task assigns runtime questions -- whether an extent is actually
    exceeded, whether an attacker-reachable input drives the value -- to ``missing``
    while leaving the hypothesis supported, because a procedure records them rather
    than gating on them. A validator that downgraded any supported hypothesis naming a
    gap contradicted that instruction and silently turned established weaknesses into
    unresolved ones, which is the shape of a false negative rather than of caution.
    """
    from vdentify.schemas.models import WeaknessHypothesis

    hypothesis = WeaknessHypothesis.model_validate({
        "claim": "The decoded length is not bounded by the destination extent.",
        "evidence": ["line 31"],
        "evidence_status": "supported",
        "missing": ["no attacker-reachable input is shown to drive the length"],
    })

    assert hypothesis.evidence_status == "supported"
    assert hypothesis.missing == [
        "no attacker-reachable input is shown to drive the length",
    ]


def test_a_stated_evidence_status_is_not_overwritten():
    from vdentify.schemas.models import WeaknessHypothesis

    hypothesis = WeaknessHypothesis.model_validate({
        "claim": "Every semantic edge this hypothesis requires is established.",
        "evidence": ["a"],
        "evidence_status": "supported",
    })

    assert hypothesis.evidence_status == "supported"


def test_a_well_formed_hypothesis_passes_through_unchanged():
    from vdentify.schemas.models import WeaknessHypothesis

    hypothesis = WeaknessHypothesis.model_validate({
        "claim": "A claim with every field present and already correctly shaped.",
        "evidence": ["a", "b"],
        "evidence_status": "supported",
        "candidate_cwe_ids": ["CWE-787"],
        "missing": ["one open edge"],
        "procedure_ids": ["bounds-capacity-guard"],
    })

    assert hypothesis.evidence == ["a", "b"]
    assert hypothesis.candidate_cwe_ids == ["CWE-787"]
    assert hypothesis.missing == ["one open edge"]
    assert hypothesis.procedure_ids == ["bounds-capacity-guard"]


def test_an_all_refuted_candidate_concludes_rejected():
    """A settled negative is an answer, not an open question.

    Concluding unresolved here would send a claim the analyst disproved to a stage
    whose job is to name which weakness it is, and would report the candidate as an
    unresolved proof obligation -- an agent's correct negative result recorded as a
    tool gap.
    """
    from vdentify.schemas.models import CandidateInvestigation

    investigation = CandidateInvestigation(
        candidate_id="c1",
        weakness_hypotheses=[
            {
                "evidence_status": "refuted",
                "claim": "The replacement helper performs matching reclamation.",
                "evidence": ["E1"],
            },
        ],
    )

    assert investigation.conclusion == "rejected"


def test_one_surviving_hypothesis_outranks_its_refuted_rival():
    """The measured xz shape: two rival readings, one of them ruled out."""
    from vdentify.schemas.models import CandidateInvestigation

    investigation = CandidateInvestigation(
        candidate_id="c1",
        weakness_hypotheses=[
            {
                "evidence_status": "supported",
                "claim": "The freed node stays marked as already processed.",
                "evidence": ["E1"],
            },
            {
                "evidence_status": "refuted",
                "claim": "A rival reading in which the freed node is read back later.",
                "evidence": ["E2"],
            },
        ],
    )

    assert investigation.conclusion == "supported"


def test_a_refuted_hypothesis_does_not_hold_a_candidate_open():
    """An unresolved sibling decides the conclusion; a refuted one contributes none."""
    from vdentify.schemas.models import CandidateInvestigation

    investigation = CandidateInvestigation(
        candidate_id="c1",
        weakness_hypotheses=[
            {
                "evidence_status": "unresolved",
                "claim": "The destination extent is known only relatively.",
                "evidence": ["E1"],
                "missing": ["the caller-supplied extent"],
            },
            {
                "evidence_status": "refuted",
                "claim": "A rival reading in which the length is bounded upstream.",
                "evidence": ["E2"],
            },
        ],
    )

    assert investigation.conclusion == "unresolved"
