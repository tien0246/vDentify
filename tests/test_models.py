"""Tests for Pydantic output models."""

import pytest
from pydantic import ValidationError

from vdentify.schemas.models import (
    AnalysisProcedureRefutation,
    CandidateFunction,
    CandidateInvestigation,
    DeepAnalysisEntry,
    DeepAnalysisResult,
    DiffCheckResult,
    HypothesisEvidenceRef,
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
                invariant="The state must remain within the accepted domain.",
                causal_operation="The changed operation consumes an unchecked state.",
                demonstrated_effect="An unsupported state reaches the operation.",
                candidate_cwe_ids=["cwe-020", "CWE-20", "CWE-703"],
                evidence_ids=["before-code-evidence"],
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
        invariant="The state must remain within the accepted domain.",
        causal_operation="The changed operation consumes an unchecked state.",
        demonstrated_effect="An unsupported state reaches the operation.",
        candidate_cwe_ids=["CWE-20"],
        evidence_ids=["before-code-evidence"],
    )


def test_an_investigation_that_found_and_wants_nothing_is_a_rejection():
    """The analyst finished; it did not fail to answer.

    ``unresolved`` is the field default and the only value carrying a further
    obligation, so an analyst that reported nothing used to emit an object that
    could not validate at all.
    """
    investigation = CandidateInvestigation(
        candidate_id="candidate-1",
        analyses=[],
        conclusion_reason=(
            "Near-total function replacement retains no causal primitive."
        ),
    )

    assert investigation.conclusion == "rejected"


def _absence_refutation() -> AnalysisProcedureRefutation:
    return AnalysisProcedureRefutation(
        procedure_id="managed-reachability-root",
        evidence_kind="absence_of_evidence",
        reason=(
            "No available body establishes that the registry is runtime-scanned."
        ),
        evidence_refs=[
            HypothesisEvidenceRef(role="before", function_name="copy_field"),
        ],
    )


def test_a_procedure_refuted_for_absence_of_evidence_is_not_a_rejection():
    """Missing representations are open obligations, never a dismissal.

    The pipeline only runs the managed-reachability evidence frontier for
    unresolved work, so a round that recorded "no body establishes the scanner"
    as a refutation used to land on ``rejected`` — with the one hook that could
    have scheduled the missing body already removed. Absence of evidence now
    keeps the conclusion unresolved whatever the round stated.
    """
    investigation = CandidateInvestigation(
        candidate_id="candidate-1",
        analyses=[],
        procedure_refutations=[_absence_refutation()],
        conclusion="rejected",
        conclusion_reason=(
            "The change is equivalent on both sides and requires no analysis."
        ),
    )

    assert investigation.conclusion == "unresolved"


def test_a_contradiction_without_a_named_fact_is_absence_of_evidence():
    refutation = AnalysisProcedureRefutation(
        procedure_id="managed-reachability-root",
        evidence_kind="contradictory_evidence",
        reason="The cited body shows no scanner consuming the registry.",
        evidence_refs=[
            HypothesisEvidenceRef(role="before", function_name="copy_field"),
        ],
    )

    assert refutation.evidence_kind == "absence_of_evidence"


def test_a_named_contradiction_is_the_only_refutation_that_closes():
    refutation = AnalysisProcedureRefutation(
        procedure_id="managed-reachability-root",
        evidence_kind="contradictory_evidence",
        contradicts_fact=(
            "The cited body shows the storage is a stack-local array whose "
            "extent this function owns."
        ),
        reason=(
            "The cited body shows the storage is a stack-local array whose extent "
            "this function owns, not runtime-managed state."
        ),
        evidence_refs=[
            HypothesisEvidenceRef(role="before", function_name="copy_field"),
        ],
    )
    investigation = CandidateInvestigation(
        candidate_id="candidate-1",
        analyses=[],
        procedure_refutations=[refutation],
        conclusion="rejected",
        conclusion_reason=(
            "Every selected procedure is positively contradicted by the cited body."
        ),
    )

    assert refutation.evidence_kind == "contradictory_evidence"
    assert investigation.conclusion == "rejected"


def _established_hypothesis() -> WeaknessHypothesis:
    """A hypothesis carrying what a finding classified from it has to cite."""
    return _hypothesis().model_copy(update={
        "evidence_status": "supported",
        "exploitation_primitive": "Drive the operation with an unaccepted state.",
        "causal_chain": [
            "The caller supplies a state the operation does not accept.",
            "The operation consumes it without establishing the domain.",
        ],
    })


def test_a_complete_hypothesis_with_nothing_left_to_ask_is_supported():
    investigation = CandidateInvestigation(
        candidate_id="candidate-1",
        analyses=[],
        weakness_hypotheses=[_established_hypothesis()],
        conclusion="unresolved",
    )

    assert investigation.conclusion == "supported"


def test_an_incomplete_hypothesis_cannot_carry_a_supported_conclusion():
    """The finding gate needs the primitive and the ordered steps.

    Without them a supported conclusion describes a claim the report cannot carry: the
    gate drops the finding once the rounds are spent, leaving the run with neither a
    finding nor anything left to ask. Downgrading buys the round that can supply them.
    """
    investigation = CandidateInvestigation(
        candidate_id="candidate-1",
        analyses=[],
        weakness_hypotheses=[_hypothesis()],
        conclusion="supported",
    )

    assert investigation.conclusion == "unresolved"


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


def test_one_causal_step_is_the_claim_restated():
    investigation = CandidateInvestigation(
        candidate_id="candidate-1",
        analyses=[],
        weakness_hypotheses=[
            _hypothesis().model_copy(update={
                "exploitation_primitive": "Drive the operation with an unaccepted state.",
                "causal_chain": ["The operation consumes an unchecked state."],
            }),
        ],
        conclusion="supported",
    )

    assert investigation.conclusion == "unresolved"


def test_a_dismissal_without_a_rationale_buys_another_round():
    """Dismissal ends a candidate, so an unexplained one must not stand.

    Raising would only repeat the identical request; asking again is the only
    response that can change the answer.
    """
    investigation = CandidateInvestigation(
        candidate_id="candidate-1",
        analyses=[],
        conclusion="rejected",
        conclusion_reason="n/a",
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


def test_investigation_schema_exposes_citation_and_withdrawal_channels():
    """The model needs both channels the ledger machinery depends on.

    ``evidence_refs`` lets a hypothesis say which records support it, so tool
    evidence is not credited to every competing claim. ``hypothesis_refutations``
    lets a later round withdraw an earlier claim — without it, ``action`` was
    hidden and forced to ``support``, so a wrong first-round conclusion could
    never be retracted.
    """
    schema = CandidateInvestigation.model_json_schema()
    hypothesis = schema["$defs"]["WeaknessHypothesis"]["properties"]

    assert "hypothesis_refutations" in schema["properties"]
    assert "evidence_refs" in hypothesis
    reference = schema["$defs"]["HypothesisEvidenceRef"]["properties"]
    # Cited by natural key, never by an opaque identifier the model could
    # invent. ``kind`` is part of that key: a function owns several records at
    # once, so naming only the function cites all of them.
    assert set(reference) == {"role", "function_name", "function_address", "kind"}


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


def test_hypothesis_revision_has_no_supersede_action():
    """``supersede`` had no producer and no use case, so it is gone.

    Withdrawal is expressed by ``refute``, which ``hypothesis_refutations``
    populates. Keeping a fourth action alive meant carrying validation and merge
    branches that could never execute.
    """
    from vdentify.schemas.models import HypothesisRevision

    action = HypothesisRevision.model_fields["action"]

    assert set(action.annotation.__args__) == {"propose", "support", "refute"}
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

    def test_static_primitive_does_not_require_a_call_chain(self):
        finding = VulnerabilityFinding(
            function_name="parse_packet",
            function_address="0x401500",
            vulnerability_type="Use-After-Free",
            cwe_id="CWE-416",
            root_cause="Object lifetime is not preserved during parsing",
            severity=SeverityLevel.HIGH,
            exploitability="Potential code execution is not demonstrated",
            attack_vectors=["Network"],
            confidence=0.7,
            exploitation_primitive="Arbitrary write",
        )
        assert finding.exploitation_primitive == "Arbitrary write"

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


class TestDeepAnalysisEntry:
    def test_schema_has_no_duplicate_security_disposition(self):
        schema = DeepAnalysisEntry.model_json_schema()

        assert "is_security_relevant" not in schema["properties"]

    def test_minimal(self):
        entry = DeepAnalysisEntry(
            function_name="process_cmd",
            change_description="Added bounds check before memcpy",
            reasoning="Prevents buffer overflow by validating input length",
        )
        assert entry.function_name == "process_cmd"
        assert entry.function_address == ""
        assert entry.interesting_patterns == []
        assert entry.summary == ""

    def test_full(self):
        entry = DeepAnalysisEntry(
            function_name="parse_header",
            function_address="0x401234",
            change_description="Added length validation",
            reasoning="Prevents heap overflow",
            interesting_patterns=["unchecked size from network input"],
            summary="Network-reachable buffer overflow",
        )
        assert entry.function_address == "0x401234"
        assert entry.change_description == "Added length validation"
        assert entry.reasoning == "Prevents heap overflow"
        assert "unchecked size" in entry.interesting_patterns[0]
        assert entry.summary == "Network-reachable buffer overflow"


class TestDeepAnalysisResult:
    def test_empty(self):
        result = DeepAnalysisResult(analyses=[])
        assert result.analyses == []
        assert result.total_functions_explored == 0

    def test_with_entries(self):
        result = DeepAnalysisResult(
            analyses=[
                DeepAnalysisEntry(
                    function_name="func_a",
                    change_description="Added check",
                    reasoning="Security fix",
                ),
                DeepAnalysisEntry(
                    function_name="func_b",
                    change_description="Refactored code",
                    reasoning="Cosmetic change",
                ),
            ],
            total_functions_explored=8,
        )
        assert len(result.analyses) == 2
        assert result.total_functions_explored == 8

    def test_json_roundtrip(self):
        result = DeepAnalysisResult(
            analyses=[
                DeepAnalysisEntry(
                    function_name="test",
                    change_description="test change",
                    reasoning="test reason",
                ),
            ],
            total_functions_explored=1,
        )
        json_str = result.model_dump_json()
        restored = DeepAnalysisResult.model_validate_json(json_str)
        assert restored.analyses[0].function_name == "test"
        assert restored.total_functions_explored == 1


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

    def test_empty_attack_vectors_rejected(self):
        with pytest.raises(ValidationError):
            VulnerabilityFinding(
                function_name="fn",
                function_address="0x0",
                vulnerability_type="Buffer Overflow",
                cwe_id="CWE-120",
                root_cause="Missing bounds check on buffer input",
                severity=SeverityLevel.HIGH,
                exploitability="Remote code execution possible",
                attack_vectors=[],  # empty
                confidence=0.9,
            )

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


def test_the_chain_contract_does_not_require_reaching_the_effect():
    """An all-or-nothing reading empties the chain and the gate then drops the finding.

    A hypothesis whose last step is unproven is still a claim: it is reported with its
    evidence and its gap. The field descriptions are the contract the model
    reads, so they have to say the steps reached are recorded and the unreached one
    goes to uncertainty.
    """
    hypothesis = WeaknessHypothesis.model_json_schema()["properties"]

    chain = hypothesis["causal_chain"]["description"]
    assert "even when a later step is unproven" in chain
    assert "rather than leaving" in chain
    assert "uncertainty" in chain

    primitive = hypothesis["exploitation_primitive"]["description"]
    assert "stops short of belongs in uncertainty" in primitive
    assert "not omitted" in primitive

    # The field the other two send the gap to must say it holds one.
    gap = hypothesis["uncertainty"]["description"]
    assert "a step the causal chain stops short of" in gap


def test_candidate_cwe_ids_say_they_scope_what_can_be_reported():
    """A retrieval key silently bounded the classifier's whole option set.

    A run established that the access lands outside the allocation and proposed only
    arithmetic records. The reference is built from these keys, so the extent records were
    never offered and the most specific reachable answer was a truncation record.
    """
    field = WeaknessHypothesis.model_json_schema()["properties"]["candidate_cwe_ids"]

    assert "They scope the taxonomy the next stage may choose from" in field["description"]
    assert "must cover the invariant this record states was violated" in field["description"]
    assert "even when the mechanism is arithmetic" in field["description"]


# ── CWE causal chain ─────────────────────────────────────────────────


def _chain_adjudication(**overrides):
    """An adjudication classifying three layers of one established causal chain."""
    from vdentify.schemas.models import CweAdjudication, CweChainLink

    base = {
        "hypothesis_label": "H1",
        "selected_cwe_id": "CWE-122",
        "cwe_chain": [
            CweChainLink(
                role="root_cause",
                cwe_id="CWE-1284",
                causal_step_indexes=[0],
                rationale="Repeated modifiers are accepted without a quantity check.",
            ),
            CweChainLink(
                role="intermediate",
                cwe_id="CWE-131",
                causal_step_indexes=[1, 2],
                rationale="Buffer size and write cursor account for them differently.",
            ),
            CweChainLink(
                role="impact",
                cwe_id="CWE-122",
                causal_step_indexes=[3],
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
    assert adjudication.cwe_chain[1].causal_step_indexes == [1, 2]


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
