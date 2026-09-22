"""Tests for crew assembly and structured task completion events."""

import json
from io import StringIO
from types import SimpleNamespace

"""The invariant families the analyst may test, one proof-obligation skill each.

This list is the only enumeration of them. The task template used to carry its own
inline list, which meant a family with a skill but no template bullet — or the
reverse — biased the analyst toward whichever set it read first.
"""


def test_llm_context_strips_internal_evidence_identifiers():
    from vdentify.agents.evidence_binding import strip_internal_identifiers

    context = strip_internal_identifiers(
        {
            "evidence_id": "internal-root",
            "nested": {
                "evidence_ids": ["internal-child"],
                "conclusion_evidence_ids": ["internal-conclusion"],
                "reasoning": "retained",
            },
        },
    )

    assert context == {"nested": {"reasoning": "retained"}}


#: ``get_config_value`` resolves every declared key from the loaded config, so a stub
#: takes the key alone and answers with the value the field declares.
_STUB_CONFIG = {
    "agent_max_iterations": 15,
    "agent_verbose": False,
    "candidate_function_count": 10,
    "diff_hunk_line_limit": 600,
}


def _stub_config_value(key):
    return _STUB_CONFIG.get(key)


def test_zero_agent_iterations_means_unbounded(monkeypatch):
    import sys

    from vdentify.agents import crew

    monkeypatch.setattr(crew, "get_config_value", lambda _name: 0)

    assert crew._agent_max_iterations() == sys.maxsize










def test_static_task_prompts_stay_within_their_context_budgets():
    from vdentify.agents.candidate_analyst import CANDIDATE_ANALYST_BACKSTORY
    from vdentify.agents.crew import (
        CLASSIFICATION_TASK_TEMPLATE,
        INVESTIGATION_TASK_TEMPLATE,
    )

    # These ceilings were 900/600/250. Every one of the three grew past them as the
    # stage instructions took on work the deleted round protocol used to do -- the
    # procedure catalog, the evidence-witness rules, the refused decisions. The guard
    # is a ceiling against runaway growth, not a record of one measurement, so it is
    # raised to sit just above the current text rather than removed.
    assert len(INVESTIGATION_TASK_TEMPLATE.split()) <= 1300
    assert len(CLASSIFICATION_TASK_TEMPLATE.split()) <= 1100
    assert len(CANDIDATE_ANALYST_BACKSTORY.split()) <= 400






def test_candidate_scope_block_omits_an_absent_side():
    from vdentify.agents.crew import candidate_scope_block
    from vdentify.schemas.models import FunctionEvidencePair, FunctionSideEvidence

    candidate = FunctionEvidencePair(
        candidate_id="candidate-1",
        similarity=0.5,
        confidence=0.9,
        after=FunctionSideEvidence(
            role="after",
            function_name="added_check",
            function_address="0x2000",
        ),
    )

    assert candidate_scope_block(candidate) == (
        "  after.function_name: added_check\n  after.function_address: 0x2000"
    )








def _stub_agent_construction(monkeypatch):
    """Let the crew builders run without an endpoint or a loaded config."""
    from vdentify.agents import candidate_analyst, crew

    monkeypatch.setattr(candidate_analyst, "get_llm", lambda _name: None)
    monkeypatch.setattr(crew, "get_config_value", _stub_config_value)
















def test_labelled_investigation_context_names_each_hypothesis_by_label():
    from vdentify.agents.crew import _labelled_investigation_context
    from vdentify.schemas.labels import hypothesis_labels
    from vdentify.schemas.models import CandidateInvestigation, WeaknessHypothesis

    def hypothesis(effect: str) -> WeaknessHypothesis:
        return WeaknessHypothesis(
            evidence_status="supported",
            claim=(
                "The copy length is compared against a span the destination extent was "
                f"never derived from, so it {effect}."
            ),
            evidence=["before-code-evidence"],
            candidate_cwe_ids=["CWE-787"],
            identity_established=True,
        )

    investigation = CandidateInvestigation(
        candidate_id="candidate-digest",
        analyses=[],
        weakness_hypotheses=[
            hypothesis("writes past the destination object"),
            hypothesis("leaks adjacent object state"),
        ],
    )
    labels = hypothesis_labels(investigation.weakness_hypotheses)

    context = _labelled_investigation_context(investigation, labels)
    rendered = json.dumps(context)

    assert [entry["label"] for entry in context["weakness_hypotheses"]] == ["H1", "H2"]
    for hypothesis_id in labels.values():
        assert hypothesis_id not in rendered


def test_task_templates_declare_exactly_the_values_their_builders_substitute():
    """A stale placeholder is a ``KeyError`` at kickoff, invisible to every other test.

    Nothing else builds these two tasks: doing so needs a configured LLM. So the
    contract between each template and its builder is pinned here instead.
    """
    from string import Formatter

    from vdentify.agents.crew import (
        CLASSIFICATION_TASK_TEMPLATE,
        INVESTIGATION_TASK_TEMPLATE,
    )

    def placeholders(template: str) -> set[str]:
        return {field for _literal, field, _spec, _conv in Formatter().parse(template) if field}

    assert placeholders(INVESTIGATION_TASK_TEMPLATE) == {
        "scope_block",
        "evidence_json",
        "procedure_catalog",
        "reviewer_direction",
    }
    assert placeholders(CLASSIFICATION_TASK_TEMPLATE) == {
        "scope_block",
        "evidence_json",
        "investigation_json",
        "procedure_obligations",
        "cwe_reference",
        "hypothesis_label_line",
    }




def test_typed_output_guardrail_parses_raw_before_checking_labels():
    from vdentify.agents.crew import _typed_output_guardrail
    from vdentify.schemas.models import CandidateInvestigation

    output = SimpleNamespace(
        pydantic=None,
        raw=CandidateInvestigation(
            analyses=[],
            conclusion="rejected",
            conclusion_reason=(
                "The changed operations do not establish a security-relevant effect."
            ),
        ).model_dump_json(),
    )
    guardrail = _typed_output_guardrail(
        "CandidateInvestigation",
        model=CandidateInvestigation,
    )

    assert guardrail(output) == (True, output)
    assert isinstance(output.pydantic, CandidateInvestigation)


def test_typed_output_guardrail_accepts_a_valid_object_after_prose():
    from vdentify.agents.crew import _typed_output_guardrail
    from vdentify.schemas.models import CandidateInvestigation

    investigation = CandidateInvestigation(
        analyses=[],
        conclusion="rejected",
        conclusion_reason=("The changed operations do not establish a security-relevant effect."),
    )
    output = SimpleNamespace(
        pydantic=None,
        raw=f"The evidence supports this result:\n{investigation.model_dump_json()}",
    )
    guardrail = _typed_output_guardrail(
        "CandidateInvestigation",
        model=CandidateInvestigation,
    )

    assert guardrail(output) == (True, output)
    assert output.pydantic == investigation


def test_a_prose_answer_is_structured_instead_of_re_investigated():
    """A rejected answer is not reformatted — CrewAI re-runs the whole task.

    A measured candidate concluded ``supported`` with a complete causal chain,
    emitted it as Markdown, and the tool-capable retry spent twenty further tool
    calls to conclude ``rejected``. Transcribing the answer keeps the decision the
    evidence already produced.
    """
    from vdentify.agents.crew import _typed_output_guardrail
    from vdentify.schemas.models import CandidateInvestigation

    investigation = CandidateInvestigation(
        analyses=[],
        conclusion="supported",
        conclusion_reason="The before side leaves the object reachable by nothing.",
    )
    calls = []

    class _Llm:
        def call(self, messages, tools=None, response_model=None):
            calls.append((messages, tools, response_model))
            return investigation

    output = SimpleNamespace(
        pydantic=None,
        raw="## Candidate Investigation\n\n**conclusion:** supported\n",
    )
    guardrail = _typed_output_guardrail(
        "CandidateInvestigation",
        model=CandidateInvestigation,
        agent=SimpleNamespace(llm=_Llm()),
    )

    assert guardrail(output) == (True, output)
    assert output.pydantic == investigation
    messages, tools, response_model = calls[0]
    # The schema has to bind at the endpoint, not in the prompt: a response model
    # with no tools is the shape CompatibleCompletion answers with a native JSON
    # Schema or JSON object response format, and tools would force it back to a
    # prompt-constrained call — the same unenforced shape that emitted Markdown.
    assert response_model is CandidateInvestigation
    assert tools is None
    assert [message["role"] for message in messages] == ["system", "user"]
    assert messages[1]["content"] == output.raw


def test_a_failed_transcription_falls_back_to_re_prompting():
    """The fallback has to be the behaviour that existed before transcribing."""
    from vdentify.agents.crew import _typed_output_guardrail
    from vdentify.schemas.models import CandidateInvestigation

    class _Llm:
        def call(self, messages, response_model=None):
            raise RuntimeError("endpoint refused the response schema")

    guardrail = _typed_output_guardrail(
        "CandidateInvestigation",
        model=CandidateInvestigation,
        agent=SimpleNamespace(llm=_Llm()),
    )

    accepted, feedback = guardrail(SimpleNamespace(pydantic=None, raw="## Candidate Investigation"))

    assert accepted is False
    assert "CandidateInvestigation" in feedback


def test_an_answer_that_already_parses_is_never_sent_for_transcription():
    from vdentify.agents.crew import _typed_output_guardrail
    from vdentify.schemas.models import CandidateInvestigation

    class _Llm:
        def call(self, messages, response_model=None):
            raise AssertionError("a parseable answer must not cost a call")

    investigation = CandidateInvestigation(
        analyses=[],
        conclusion="rejected",
        conclusion_reason="The changed operations establish no security effect.",
    )
    output = SimpleNamespace(pydantic=None, raw=investigation.model_dump_json())
    guardrail = _typed_output_guardrail(
        "CandidateInvestigation",
        model=CandidateInvestigation,
        agent=SimpleNamespace(llm=_Llm()),
    )

    assert guardrail(output) == (True, output)


def test_classification_guardrail_rejects_a_finding_with_no_hypothesis_label():
    # An unresolved label leaves hypothesis_id empty, and _gate_findings then drops
    # the finding without it ever reaching the report.
    from vdentify.agents.crew import (
        _classification_label_check,
        _typed_output_guardrail,
    )

    guardrail = _typed_output_guardrail(
        "CandidateClassification",
        _classification_label_check({"H1": "digest-a"}),
    )
    output = SimpleNamespace(
        pydantic=SimpleNamespace(
            findings=[
                SimpleNamespace(hypothesis_label="", cwe_id="CWE-787", ordered_evidence=[]),
            ],
            cwe_adjudications=[],
        ),
    )

    accepted, feedback = guardrail(output)
    assert accepted is False
    assert "CWE-787" in feedback
    assert "H1" in feedback


def test_classification_guardrail_rejects_an_adjudication_with_no_hypothesis_label():
    """The schema accepts the empty label only because the pipeline writes it back.

    Resolution clears a consumed label, and the checkpoint has to be able to read
    that record again, so the field's pattern admits the empty string. Nothing the
    classifier itself produces may already be in that state, which is what this
    guardrail keeps true.
    """
    from vdentify.agents.crew import (
        _classification_label_check,
        _typed_output_guardrail,
    )

    guardrail = _typed_output_guardrail(
        "CandidateClassification",
        _classification_label_check({"H1": "digest-a"}),
    )
    output = SimpleNamespace(
        pydantic=SimpleNamespace(
            findings=[],
            cwe_adjudications=[SimpleNamespace(hypothesis_label="", selected_cwe_id="CWE-125")],
        ),
    )

    accepted, feedback = guardrail(output)
    assert accepted is False
    assert "CWE-125" in feedback
    assert "H1" in feedback


def test_typed_output_guardrail_is_accepted_by_task_construction():
    # crew.py uses PEP 563 string annotations while Task's validator compares the
    # raw annotation object to tuple[bool, Any], so annotating the guardrail's
    # return type makes Task construction fail. Pin that it stays constructible.
    from crewai import Task

    from vdentify.agents.crew import _typed_output_guardrail

    task = Task(
        description="d",
        expected_output="e",
        guardrail=_typed_output_guardrail("CandidateInvestigation"),
    )

    assert task.guardrail is not None


def test_classification_evidence_uses_content_addressed_manifests():
    from vdentify.agents.crew import _classification_evidence
    from vdentify.schemas.models import FunctionEvidencePair, ToolEvidence

    evidence = FunctionEvidencePair(
        candidate_id="candidate",
        similarity=0.5,
        confidence=0.9,
        targeted_evidence=[
            ToolEvidence(
                tool_name="check_local_microcode_def_use",
                arguments={
                    "role": "before",
                    "function_name_or_address": "copy_field",
                    "source_instruction_address": "0x1010",
                    "sink_instruction_address": "0x1020",
                },
                payload={
                    "status": "success",
                    "role": "before",
                    "function_name": "copy_field",
                    "function_address": "0x1000",
                    "scope": "same_block_direct_def_use",
                    "source_instruction_address": "0x1010",
                    "sink_instruction_address": "0x1020",
                    "edge_count": 1,
                    "edges": [
                        {
                            "edge_index": 0,
                            "storage_kind": "register",
                            "storage_key": "r0",
                            "provenance": "microcode_same_block_def_use",
                            "source": {
                                "instruction_address": "0x1010",
                                "instruction": "mov r0, r1",
                                "operand": "r0",
                                "operand_role": "dest",
                                "operand_type": "register",
                                "operand_size": 8,
                            },
                            "sink": {
                                "instruction_address": "0x1020",
                                "instruction": "call sink",
                                "operand": "r0",
                                "operand_role": "arg0",
                                "operand_type": "register",
                                "operand_size": 8,
                            },
                        },
                    ],
                },
            ),
            ToolEvidence(
                tool_name="get_pseudocode",
                arguments={"role": "after", "function_name_or_address": "copy_field"},
                payload={
                    "status": "success",
                    "role": "after",
                    "function_name": "copy_field",
                    "function_address": "0x1020",
                    "total_lines": 2,
                    "lines": [
                        {"line": 1, "text": "raw patched pseudocode"},
                        {"line": 2, "text": "more raw pseudocode"},
                    ],
                },
            ),
        ],
    )

    compact = _classification_evidence(evidence)
    value_flow = compact.targeted_evidence[0].payload
    pseudocode = compact.targeted_evidence[1].payload

    assert value_flow["edge_count"] == 1
    assert value_flow["edges"] == [
        {
            "edge_index": 0,
            "storage_kind": "register",
            "storage_key": "r0",
            "provenance": "microcode_same_block_def_use",
            "source": {
                "instruction_address": "0x1010",
                "operand_role": "dest",
                "operand_type": "register",
                "operand_size": 8,
            },
            "sink": {
                "instruction_address": "0x1020",
                "operand_role": "arg0",
                "operand_type": "register",
                "operand_size": 8,
            },
        },
    ]
    assert len(value_flow["content_digest"]) == 64
    assert "instruction" not in value_flow["edges"][0]["source"]
    assert "operand" not in value_flow["edges"][0]["sink"]
    assert pseudocode["record_counts"] == {"lines": 2}
    assert "lines" not in pseudocode
    assert len(pseudocode["content_digest"]) == 64


class TestTaskCompletionCallback:
    """Tests for _task_completion_callback()."""

    def test_callback_with_pydantic_output(self):
        from vdentify.agents.crew import _task_completion_callback

        VulnReport = type(
            "VulnerabilityReport",
            (),
            {
                "model_dump": lambda self: {
                    "total_findings": 2,
                    "executive_summary": "Test summary",
                },
            },
        )
        model = VulnReport()
        model.total_findings = 2
        model.executive_summary = "Test summary"

        output = SimpleNamespace(
            name="Report Writing",
            agent="Report Writer",
            summary="Done",
            pydantic=model,
            raw="",
        )

        from vdentify.runtime import (
            EventGroup,
            StdoutEventSink,
            configure_event_sink,
            event_scope,
            reset_event_sink,
        )

        stream = StringIO()
        configure_event_sink(StdoutEventSink(stream))
        try:
            with event_scope(
                run_id="run",
                scope_id="report:writer",
                group=EventGroup.REPORT,
                stage="writer",
            ):
                _task_completion_callback(output)
        finally:
            reset_event_sink()

        event = json.loads(stream.getvalue())
        assert event["name"] == "diagnostic.info"
        assert event["data"]["output_type"] == "VulnerabilityReport"

    def test_callback_with_raw_output(self):
        from vdentify.agents.crew import _task_completion_callback

        output = SimpleNamespace(
            name="Test Task",
            agent="Test Agent",
            summary="Completed",
            pydantic=None,
            raw="Some raw output text here",
        )

        _task_completion_callback(output)

    def test_callback_with_no_output(self):
        from vdentify.agents.crew import _task_completion_callback

        output = SimpleNamespace(
            name=None,
            agent="Agent",
            summary=None,
            pydantic=None,
            raw="",
        )

        _task_completion_callback(output)


def _report_finding(function_name: str, function_address: str):
    from vdentify.schemas.models import (
        VulnerabilityFinding,
    )

    return VulnerabilityFinding(
        function_name=function_name,
        function_address=function_address,
        hypothesis_id="hypothesis-1",
        vulnerability_type="Buffer Overflow",
        cwe_id="CWE-120",
        root_cause="A caller-controlled length reaches a fixed-size copy.",
        exploitability="An oversized argument terminates the process.",
        attack_vectors=["Oversized command-line argument"],
        confidence=0.8,
    )


def _report_crew():
    from unittest.mock import patch

    from vdentify.agents import crew as crew_module
    from vdentify.schemas.models import CandidateAssessment, DiffCheckResult

    diff_result = DiffCheckResult(
        total_functions=2,
        candidate_functions=[],
        summary="Two functions changed.",
    )
    assessments = [
        CandidateAssessment(
            candidate_id="candidate-1",
            analyses=[],
            findings=[_report_finding("parse_record", "0x1000")],
        ),
        CandidateAssessment(
            candidate_id="candidate-2",
            analyses=[],
            findings=[],
            conclusion="rejected",
            conclusion_reason="The changed operations are semantically equivalent.",
        ),
    ]
    with (
        patch.object(crew_module, "get_config_value", _stub_config_value),
        patch("vdentify.agents.report_writer.get_llm", return_value=None),
    ):
        return crew_module.create_evidence_report_crew(diff_result, assessments)








def test_report_task_does_not_ask_for_fields_the_pipeline_overwrites():
    """Transcribing a field the code re-pins is cost with no effect.

    _reconcile_report_findings copies code-derived fields back from the source
    candidate, so a report writer instructed to restate them is doing work that is
    discarded.
    """
    from vdentify.agents.tasks.report_writing_task import DESCRIPTION
    from vdentify.cli import _PRESERVED_REPORT_FIELDS

    overwritten = set(_PRESERVED_REPORT_FIELDS)
    instructed = sorted(field for field in overwritten if f"• {field}:" in DESCRIPTION)

    assert instructed == []
    # The two it does own are still spelled out. function_name is not among them:
    # it is re-pinned from the source candidate, because a name the writer retypes is
    # an opaque token whose transcription slip cannot be normalized the way a
    # differently spelled address can, and one measured run aborted on exactly that.
    for field in ("function_address", "patch_description"):
        assert f"• {field}:" in DESCRIPTION


def test_agent_prompts_reference_no_input_the_pipeline_never_supplies():
    """An instruction about an absent input can only be followed by inventing one."""
    from vdentify.agents.report_writer import BACKSTORY as REPORT_BACKSTORY
    # No deployment model, product identity, or runtime environment is supplied.
    assert "deployment context" not in REPORT_BACKSTORY.lower()
    # And the report writer is no longer told to add a per-finding narrative that
    # VulnerabilityReportEntry has no field for.
    assert "the report MUST include" not in REPORT_BACKSTORY










def test_a_hypothesis_open_only_on_an_execution_witness_is_told_it_is_supported():
    """The guardrail has to name the way out, or it only says no.

    Under the split contract an unresolved verdict means a proof obligation is still
    unmet, so a hypothesis whose sole open point is an execution witness has to move
    -- and the only move that keeps the weakness named is supported with that point in
    uncertainty.
    """
    from vdentify.agents.crew import _investigation_output_check

    check = _investigation_output_check()
    output = SimpleNamespace(
        weakness_hypotheses=[
            SimpleNamespace(
                procedure_ids=["bounds-capacity-guard"],
                evidence_status="unresolved",
                claim="A caller-controlled length reaches a fixed-size destination.",
                missing=[],
            ),
        ],
    )

    feedback = check(output)

    assert "uncertainty" in feedback
    assert "is supported" in feedback


def test_an_execution_witness_alone_does_not_block_a_supported_hypothesis():
    from vdentify.agents.crew import _investigation_output_check

    check = _investigation_output_check()
    output = SimpleNamespace(
        weakness_hypotheses=[
            SimpleNamespace(
                procedure_ids=["bounds-capacity-guard"],
                evidence_status="supported",
                claim="A caller-controlled length reaches a fixed-size destination.",
                missing=[],
            ),
        ],
    )

    assert check(output) == ""


def test_investigation_guardrail_rejects_a_named_unread_helper_body():
    from types import SimpleNamespace

    from vdentify.agents.crew import _investigation_output_check

    check = _investigation_output_check()
    output = SimpleNamespace(
        weakness_hypotheses=[
            SimpleNamespace(
                procedure_ids=["managed-reachability-root"],
                evidence_status="unresolved",
                claim="A produced object is held across an allocation span.",
                missing=["Body evidence for sub_22F610 is still required."],
            ),
        ],
    )

    feedback = check(output)

    assert "Call get_pseudocode" in feedback
    assert "sub_22F610" in feedback


def test_investigation_guardrail_accepts_an_unavailable_helper_body():
    from types import SimpleNamespace

    from vdentify.agents.crew import _investigation_output_check

    check = _investigation_output_check()
    output = SimpleNamespace(
        weakness_hypotheses=[
            SimpleNamespace(
                procedure_ids=["managed-reachability-root"],
                evidence_status="unresolved",
                claim="A produced object is held across an allocation span.",
                missing=["Body evidence for sub_22F610 is unavailable after decompilation failed."],
            ),
        ],
    )

    assert check(output) == ""




class TestAnalysisSkillObligations:
    """Every skill states obligations the family it names can actually carry.

    A skill is the only family-specific text that reaches the analyst, so an
    obligation that is too strict, too loose, or aimed at the wrong family steers the
    hypothesis it was meant to discipline.
    """















class TestAddedFamilyObligations:
    """The eight families added after the first six, and the boundaries between them.

    Each exists because it has a causal topology the earlier six cannot express — not
    because it maps to a CWE. Where two families can hold one chain, both name the
    boundary, since the analyst may load only one of them.
    """
















def test_a_pillar_classification_is_rejected_before_it_costs_an_evidence_round():
    """The finding gate already discards a Pillar, so accepting one wastes a round.

    One measured candidate lost two of five rounds to a Pillar the supplied
    reference never listed: the classifier named it, the round completed, and the
    gate dropped every finding it produced.
    """
    from vdentify.agents.crew import _classification_label_check

    check = _classification_label_check({"H1": "hypothesis-1"})
    pillar = SimpleNamespace(
        findings=[
            SimpleNamespace(hypothesis_label="H1", cwe_id="CWE-664", ordered_evidence=[]),
        ],
        cwe_adjudications=[SimpleNamespace(hypothesis_label="H1")],
    )
    reportable = SimpleNamespace(
        findings=[
            SimpleNamespace(hypothesis_label="H1", cwe_id="CWE-416", ordered_evidence=[]),
        ],
        cwe_adjudications=[SimpleNamespace(hypothesis_label="H1")],
    )

    message = check(pillar)

    assert "CWE-664" in message
    assert "Pillar" in message
    # A Class is deliberately still allowed: evidence cannot always narrow further.
    assert check(reportable) == ""


def test_a_discouraged_mapping_is_rejected_before_it_costs_an_evidence_round():
    """MITRE states per record whether it may classify a real weakness.

    Measured runs settled on CWE-20 and CWE-119, which MITRE marks Discouraged, for
    changes whose evidence supported a mappable descendant. Abstraction alone does
    not catch either: CWE-119 is a Class, and the Pillar rule deliberately allows a
    Class because evidence cannot always narrow past one.
    """
    from vdentify.agents.crew import (
        _classification_label_check,
        _typed_output_guardrail,
    )

    guardrail = _typed_output_guardrail(
        "CandidateClassification",
        _classification_label_check({"H1": "digest-a"}),
    )
    output = SimpleNamespace(
        pydantic=SimpleNamespace(
            findings=[
                SimpleNamespace(hypothesis_label="H1", cwe_id="CWE-119", ordered_evidence=[]),
            ],
            cwe_adjudications=[SimpleNamespace(hypothesis_label="H1", selected_cwe_id="CWE-119")],
        ),
    )

    accepted, feedback = guardrail(output)
    assert accepted is False
    assert "CWE-119" in feedback


def test_a_mappable_class_is_not_rejected_by_the_mapping_usage_rule():
    """A broad-but-usable record stays selectable; only MITRE's refusal blocks one."""
    from vdentify.knowledge_loader import is_discouraged_taxonomy_mapping

    # CWE-672 is a Class MITRE marks Allowed; CWE-119 is a Class it marks Discouraged.
    assert not is_discouraged_taxonomy_mapping("CWE-672")
    assert is_discouraged_taxonomy_mapping("CWE-119")
    assert not is_discouraged_taxonomy_mapping("CWE-787")


def test_a_classifiable_hypothesis_with_no_adjudication_is_refused():
    """Every retained classifiable hypothesis owes one explicit taxonomy decision.

    Nothing checked that direction. One measured candidate carried a supported
    hypothesis proposing CWE-787 and CWE-119, emitted no finding or adjudication for
    it, and reported only a parser record from a sibling hypothesis — while both
    proposed records were present in the supplied reference.
    """
    from vdentify.agents.crew import (
        _classification_label_check,
        _typed_output_guardrail,
    )

    guardrail = _typed_output_guardrail(
        "CandidateClassification",
        _classification_label_check(
            {"H1": "digest-a", "H2": "digest-b"},
            {"H2": ("CWE-787", "CWE-119")},
        ),
    )
    output = SimpleNamespace(
        pydantic=SimpleNamespace(
            findings=[
                SimpleNamespace(hypothesis_label="H1", cwe_id="CWE-1288", ordered_evidence=[]),
            ],
            cwe_adjudications=[SimpleNamespace(hypothesis_label="H1", selected_cwe_id="CWE-1288")],
        ),
    )

    accepted, feedback = guardrail(output)
    assert accepted is False
    assert "H2" in feedback
    assert "CWE-787" in feedback
    assert "taxonomy_gap" in feedback


def test_an_answered_hypothesis_passes_the_same_check():
    """Declining is allowed; going silent is not."""
    from vdentify.agents.crew import (
        _classification_label_check,
        _typed_output_guardrail,
    )

    guardrail = _typed_output_guardrail(
        "CandidateClassification",
        _classification_label_check({"H1": "digest-a"}, {"H1": ("CWE-787",)}),
    )
    output = SimpleNamespace(
        pydantic=SimpleNamespace(
            findings=[
                SimpleNamespace(hypothesis_label="H1", cwe_id="CWE-787", ordered_evidence=[]),
            ],
            cwe_adjudications=[
                SimpleNamespace(
                    hypothesis_label="H1",
                    decision="selected",
                    selected_cwe_id="CWE-787",
                    cwe_chain=[],
                    rejected_cwe_ids=[],
                ),
            ],
        ),
    )

    accepted, _ = guardrail(output)
    assert accepted is True


def _plain_candidate():
    """The smallest candidate an investigation prompt can be built from."""
    from vdentify.schemas.models import FunctionEvidencePair

    return FunctionEvidencePair(
        candidate_id="candidate-1",
        similarity=0.8,
        confidence=0.9,
    )


def test_the_investigation_analyst_receives_the_binql_tools(monkeypatch):
    """The analyst reaches the evidence tools itself.

    It used to be built with an empty tool list on purpose: it named the evidence it
    needed as typed requests and the pipeline executed them between rounds. Every log
    line recorded ``tools=[]``, and a candidate's whole evidence set cost it a
    round. The tools are attached now, minus the deterministic seed builder.
    """
    from crewai.tools import BaseTool

    from vdentify.agents.crew import create_candidate_investigation_crew

    class _StubTool(BaseTool):
        name: str = ""
        description: str = "stub"

        def _run(self) -> str:
            return ""

    _stub_agent_construction(monkeypatch)
    tools = [
        _StubTool(name=name)
        for name in ("compare_function_evidence_batch", "get_pseudocode", "get_callers")
    ]

    crew, _task = create_candidate_investigation_crew(_plain_candidate(), tools)

    analyst = crew.agents[0]
    assert [tool.name for tool in analyst.tools] == [
        "get_callers",
        "get_pseudocode",
        "invoke_function",
        "load_analysis_procedure",
    ]


def test_the_classifier_is_given_no_tools_at_all(monkeypatch):
    """The stage that must not acquire evidence is given nothing to call.

    It briefly carried the typed finalization channel, which is not an evidence tool
    but is still a tool: it put a tool-calling surface on an agent whose whole reason
    for existing is that it has none, and the separation then needed a paragraph
    explaining that the one tool did not count. The typed answer arrives through the
    task's ``output_pydantic``, and the guardrail transcribes or re-prompts one that
    does not parse, which is how the report writer has always worked.
    """
    from vdentify.agents.crew import create_candidate_classification_crew
    from vdentify.schemas.models import CandidateInvestigation

    _stub_agent_construction(monkeypatch)

    crew, task = create_candidate_classification_crew(
        _plain_candidate(),
        CandidateInvestigation(conclusion="unresolved"),
        cwe_reference="CWE-787: Out-of-bounds Write",
    )

    assert crew.agents[0].tools == []
    assert task.output_pydantic.__name__ == "CandidateClassification"
    assert task.guardrail is not None




def test_the_schema_offers_no_evidence_judgement_to_the_classifier():
    """The refused decision is gone from the contract instead of policed in a retry.

    The classification task already separates an identity condition -- which object or
    value the changed operations act on, their ordering, which side performs them --
    from an execution witness, a fact about what happens at run time around operations
    already identified. It already says a hypothesis whose remaining gaps are execution
    witnesses names its weakness distinctly.

    Two measured candidates ignored that and answered insufficient_evidence on
    execution-witness rationales -- "does not establish the destination object's
    extent", "does not establish that reclamation occurs during the span" -- so both
    runs reported nothing for work they had already done. That was first met with a
    guardrail branch that refused the value, which meant the schema invited a state the
    code then spent a re-prompt forbidding. The state is simply not in the schema now.
    """
    from vdentify.schemas.models import CandidateClassification, CweAdjudication

    # What the classifier is shown is the response schema, so that is where the answer
    # has to be absent -- not in a branch that reads it back and re-prompts.
    schema = json.dumps(CandidateClassification.model_json_schema())
    assert "insufficient_evidence" not in schema
    decision = CweAdjudication.model_json_schema()["properties"]["decision"]
    assert decision["enum"] == ["selected", "taxonomy_gap"]

    # A checkpoint written under the old contract still has to load, and a model that
    # emits the retired value anyway is folded rather than failed: the two answers were
    # indistinguishable downstream -- no selection, no finding -- and the reason the old
    # record gave survives verbatim in its rationale.
    legacy = CweAdjudication.model_validate({
        "hypothesis_label": "H1",
        "decision": "insufficient_evidence",
        "selected_cwe_id": None,
        "rationale": "The terminal lifetime witness remains unresolved.",
    })
    assert legacy.decision == "taxonomy_gap"
    assert legacy.rationale == "The terminal lifetime witness remains unresolved."


def test_a_taxonomy_gap_on_an_offered_hypothesis_is_restated_once():
    """The same refusal reappeared wearing the other non-selected decision.

    With insufficient_evidence refused, one measured candidate answered taxonomy_gap
    instead and gave the same reason underneath: "CWE-416 requires demonstrated reuse or
    reference after memory has been freed", so "neither supplied record matches". That
    reads a record's definition as a proof obligation. A CWE describes a weakness; the
    witness that it executes is what analysis_status carries.

    taxonomy_gap is still a real answer -- the established semantics genuinely may match
    no supplied record -- so this is not a refusal. The rule is stated back once, and a
    stage that repeats its answer has answered.
    """
    from vdentify.agents.crew import _classification_label_check

    check = _classification_label_check({"H1": "digest-a"}, {"H1": ("CWE-416",)})
    typed = SimpleNamespace(
        findings=[],
        cwe_adjudications=[
            SimpleNamespace(
                hypothesis_label="H1",
                decision="taxonomy_gap",
                selected_cwe_id=None,
            ),
        ],
    )

    first = check(typed)
    assert "H1" in first
    assert "execution witness" in first
    assert "proof obligation" in first

    # Asked again, the stage's repeated answer stands.
    assert check(typed) == ""


def test_an_unoffered_hypothesis_may_still_be_answered_on_evidence():
    """The refusal is scoped to what this stage was actually asked to classify."""
    from vdentify.agents.crew import _classification_label_check

    check = _classification_label_check(
        {"H1": "digest-a", "H2": "digest-b"},
        {"H2": ("CWE-787",)},
    )
    typed = SimpleNamespace(
        findings=[],
        cwe_adjudications=[
            SimpleNamespace(
                hypothesis_label="H1",
                decision="insufficient_evidence",
                selected_cwe_id=None,
            ),
            SimpleNamespace(
                hypothesis_label="H2",
                decision="selected",
                selected_cwe_id="CWE-787",
                cwe_chain=[],
                rejected_cwe_ids=[],
            ),
        ],
    )

    assert check(typed) == ""




def test_an_uncompared_proposed_record_is_refused_before_the_candidate_dies():
    """The measured loss this check exists for.

    One run selected CWE-805, rejected ten records, and omitted the two the
    hypothesis had proposed. The deterministic validator downstream requires every
    proposed record to be the selection, a retained chain layer, or a rejection, and
    failing it fails the whole candidate with no second call -- so a complete finding
    became no finding over the omission alone. Refusing here costs one call instead.
    """
    from vdentify.agents.crew import _classification_label_check

    check = _classification_label_check(
        {"H1": "digest-a"},
        {"H1": ("CWE-119", "CWE-125", "CWE-787")},
    )
    typed = SimpleNamespace(
        findings=[SimpleNamespace(hypothesis_label="H1", cwe_id="CWE-805", ordered_evidence=[])],
        cwe_adjudications=[
            SimpleNamespace(
                hypothesis_label="H1",
                decision="selected",
                selected_cwe_id="CWE-805",
                cwe_chain=[],
                rejected_cwe_ids=["CWE-121", "CWE-122", "CWE-825"],
            ),
        ],
    )

    feedback = check(typed)

    assert "CWE-125" in feedback
    assert "CWE-787" in feedback
    # CWE-119 is Discouraged, so the reference substitutes it out and the validator
    # never asks for it. Demanding it here would recreate the contradiction that
    # already cost one measured run its finding.
    assert "CWE-119" not in feedback


def test_a_retained_chain_layer_is_not_owed_a_rejection():
    """A proposed record kept as a cwe_chain layer has been accounted for."""
    from vdentify.agents.crew import _classification_label_check

    check = _classification_label_check(
        {"H1": "digest-a"},
        {"H1": ("CWE-193", "CWE-787")},
    )
    typed = SimpleNamespace(
        findings=[SimpleNamespace(hypothesis_label="H1", cwe_id="CWE-787", ordered_evidence=[])],
        cwe_adjudications=[
            SimpleNamespace(
                hypothesis_label="H1",
                decision="selected",
                selected_cwe_id="CWE-787",
                cwe_chain=[SimpleNamespace(cwe_id="CWE-193")],
                rejected_cwe_ids=[],
            ),
        ],
    )

    assert check(typed) == ""


def test_a_taxonomy_gap_owes_no_rejections():
    """taxonomy_gap declines the whole reference; it produces no finding to validate."""
    from vdentify.agents.crew import _classification_label_check

    check = _classification_label_check(
        {"H1": "digest-a"},
        {"H1": ("CWE-125", "CWE-787")},
    )
    typed = SimpleNamespace(
        findings=[],
        cwe_adjudications=[
            SimpleNamespace(
                hypothesis_label="H1",
                decision="taxonomy_gap",
                selected_cwe_id="",
                cwe_chain=[],
                rejected_cwe_ids=[],
            ),
        ],
    )

    # The first taxonomy_gap is stated back once; that is the taxonomy_gap rule, not
    # this one, and the message must not be about uncompared records.
    first = check(typed)
    assert "taxonomy_gap" in first
    assert "never compared" not in first
    assert check(typed) == ""














def _side(name: str, address: str):
    """One side of a candidate, as far as the selector helper reads it."""
    return SimpleNamespace(function_name=name, function_address=address)


def test_the_candidates_own_function_is_not_a_request_for_its_body():
    """The measured false positive this exclusion exists for.

    A candidate recorded that allocation provenance was not established by "the
    available sub_5F70 body" -- a settled negative about the body the session was
    handed and had read on both sides twice. The rule read the function name plus the
    word "body" as a request for pseudocode, told the analyst to fetch what it already
    had, and killed the candidate when the retry restated the same gap.
    """
    from vdentify.agents.crew import (
        _candidate_own_selectors,
        _investigation_output_check,
    )

    evidence = SimpleNamespace(
        before=_side("sub_5F70", "0x0000000000005f70"),
        after=_side("sub_5F70", "0x0000000000005f70"),
    )
    check = _investigation_output_check(_candidate_own_selectors(evidence))
    typed = SimpleNamespace(
        weakness_hypotheses=[
            SimpleNamespace(
                procedure_ids=["resource-release-accounting"],
                evidence_status="unresolved",
                claim="Repeated release on a recursive path.",
                missing=[
                    (
                        "Allocation provenance and ownership responsibility for a1 are "
                        "not established by the available sub_5F70 body; the "
                        "release-accounting procedure requires release responsibility."
                    ),
                ],
            ),
        ],
    )

    assert check(typed) == ""


def test_an_unread_helper_is_still_reported():
    """The true positive the same run produced elsewhere, which must survive.

    That candidate named two helpers it had not fetched, read them on the retry, then
    named a third. Every one of those is a request for a body the session does not
    hold, and excluding the candidate's own sides must not silence them.
    """
    from vdentify.agents.crew import (
        _candidate_own_selectors,
        _investigation_output_check,
    )

    evidence = SimpleNamespace(
        before=_side("sub_41770", "0x0000000000041770"),
        after=_side("sub_41770", "0x0000000000041770"),
    )
    check = _investigation_output_check(_candidate_own_selectors(evidence))
    typed = SimpleNamespace(
        weakness_hypotheses=[
            SimpleNamespace(
                procedure_ids=["bounds-capacity-guard"],
                evidence_status="unresolved",
                claim="A widened capacity comparison.",
                missing=[
                    (
                        "The body or contract of sub_7D040 is needed to establish the "
                        "returned count's range."
                    ),
                ],
            ),
        ],
    )

    feedback = check(typed)

    assert "sub_7D040" in feedback
    assert "get_pseudocode" in feedback


def test_a_settled_unavailable_body_stays_settled():
    """The pre-existing escape stays: a tool that reported failure is not a gap to close."""
    from vdentify.agents.crew import _investigation_output_check

    check = _investigation_output_check(frozenset())
    typed = SimpleNamespace(
        weakness_hypotheses=[
            SimpleNamespace(
                procedure_ids=["bounds-capacity-guard"],
                evidence_status="unresolved",
                claim="A widened capacity comparison.",
                missing=["The body of sub_7D040 is unavailable; get_pseudocode failed."],
            ),
        ],
    )

    assert check(typed) == ""


def test_an_unread_helper_is_reported_once_not_every_round():
    """The measured loss this bound exists for.

    A candidate named two helpers it had not fetched, read both on the retry, and then
    named a third. Each nudge is a new round, so a rule that fires every round can
    never be satisfied by an analyst that keeps finding further helpers -- which is the
    analyst working correctly. The single retry was spent on the second nudge and the
    candidate was lost with a complete investigation in hand.
    """
    from vdentify.agents.crew import (
        _candidate_own_selectors,
        _investigation_output_check,
    )

    evidence = SimpleNamespace(
        before=_side("sub_41770", "0x0000000000041770"),
        after=_side("sub_41770", "0x0000000000041770"),
    )
    check = _investigation_output_check(_candidate_own_selectors(evidence))

    def attempt(missing: str):
        return SimpleNamespace(
            weakness_hypotheses=[
                SimpleNamespace(
                    procedure_ids=["bounds-capacity-guard"],
                    evidence_status="unresolved",
                    claim="A widened capacity comparison.",
                    missing=[missing],
                ),
            ],
        )

    first = check(attempt("The body or contract of sub_7D670/sub_7D650 is needed."))
    assert "sub_7D670" in first
    assert "sub_7D650" in first

    # The analyst read those two and named a third. That is progress, not defiance,
    # and refusing again would spend the last retry and fail the candidate.
    assert check(attempt("The body or contract of sub_7D040 is needed.")) == ""


def test_the_one_shot_bound_is_per_session_not_global():
    """A fresh candidate gets its own statement of the rule."""
    from vdentify.agents.crew import _investigation_output_check

    typed = SimpleNamespace(
        weakness_hypotheses=[
            SimpleNamespace(
                procedure_ids=["bounds-capacity-guard"],
                evidence_status="unresolved",
                claim="c",
                missing=["The body of sub_ABC123 is needed."],
            ),
        ],
    )

    assert "sub_ABC123" in _investigation_output_check(frozenset())(typed)
    assert "sub_ABC123" in _investigation_output_check(frozenset())(typed)


def test_two_broken_rules_are_reported_in_one_round():
    """A rejection re-runs the whole task, so one rule per round charges a round each.

    ``Task.guardrail_max_retries`` bounds rounds, not rules, so an answer breaking two
    rules could exhaust the budget and fail the candidate while each rule had spoken
    only once.
    """
    from vdentify.agents.crew import _classification_label_check

    check = _classification_label_check(
        {"H1": "digest-a", "H2": "digest-b"},
        {"H1": ("CWE-125", "CWE-787"), "H2": ("CWE-416",)},
    )
    typed = SimpleNamespace(
        findings=[
            SimpleNamespace(hypothesis_label="H1", cwe_id="CWE-805", ordered_evidence=[]),
        ],
        cwe_adjudications=[
            SimpleNamespace(
                hypothesis_label="H1",
                decision="selected",
                selected_cwe_id="CWE-805",
                cwe_chain=[],
                rejected_cwe_ids=[],
            ),
        ],
    )

    feedback = check(typed)

    # H2 was left unanswered and H1's proposed records were never compared. Both
    # arrive together rather than costing a round apiece.
    assert "more than one rule" in feedback
    assert "H2" in feedback
    assert "CWE-125" in feedback
    assert "CWE-787" in feedback
    assert "1." in feedback
    assert "2." in feedback


def test_one_broken_rule_still_reads_as_itself():
    """A single violation is stated plainly, with no list framing around it.

    CWE-119 is Discouraged for mapping without being a Pillar, so exactly one rule
    answers it. A Pillar would break both, and saying so twice would be accurate.
    """
    from vdentify.agents.crew import _classification_label_check

    check = _classification_label_check({"H1": "digest-a"}, {"H1": ("CWE-787",)})
    typed = SimpleNamespace(
        findings=[
            SimpleNamespace(hypothesis_label="H1", cwe_id="CWE-119", ordered_evidence=[]),
        ],
        cwe_adjudications=[
            SimpleNamespace(
                hypothesis_label="H1",
                decision="selected",
                selected_cwe_id="CWE-119",
                cwe_chain=[],
                rejected_cwe_ids=["CWE-787"],
            ),
        ],
    )

    feedback = check(typed)

    assert "more than one rule" not in feedback
    assert "not to be used when mapping" in feedback


def test_an_unknown_label_is_answered_alone():
    """Rules keyed on labels describe a different answer when the label does not exist."""
    from vdentify.agents.crew import _classification_label_check

    check = _classification_label_check(
        {"H1": "digest-a"},
        {"H1": ("CWE-787",)},
    )
    typed = SimpleNamespace(
        findings=[
            SimpleNamespace(hypothesis_label="H9", cwe_id="CWE-664", ordered_evidence=[]),
        ],
        cwe_adjudications=[
            SimpleNamespace(
                hypothesis_label="H9",
                decision="selected",
                selected_cwe_id="CWE-664",
                cwe_chain=[],
                rejected_cwe_ids=[],
            ),
        ],
    )

    feedback = check(typed)

    assert "do not exist" in feedback
    assert "more than one rule" not in feedback
    # The Pillar and silent-hypothesis rules would both fire against H1, and saying so
    # would describe an answer that never arrived.
    assert "Pillar" not in feedback


def test_sequential_violations_are_not_merged_by_this():
    """The bound this cannot cross, from the run that motivated the change.

    A candidate answered H1 alone; the silent-hypothesis rule reported H2. The retry
    added H2 as taxonomy_gap, which the restatement rule then reported, and the budget
    was gone. The second violation did not exist when the first was reported -- the
    answer created it in response -- so combining messages cannot merge them. Only the
    round budget covers that sequence.
    """
    from vdentify.agents.crew import _classification_label_check

    check = _classification_label_check(
        {"H1": "digest-a", "H2": "digest-b"},
        {"H1": ("CWE-415",), "H2": ("CWE-416",)},
    )

    def answer(adjudications):
        return SimpleNamespace(findings=[], cwe_adjudications=adjudications)

    h1_only = [
        SimpleNamespace(
            hypothesis_label="H1",
            decision="selected",
            selected_cwe_id="CWE-415",
            cwe_chain=[],
            rejected_cwe_ids=[],
        ),
    ]
    first = check(answer(h1_only))
    assert "H2" in first
    assert "taxonomy_gap" not in first.split("Emit exactly one")[0]

    second = check(answer([
        *h1_only,
        SimpleNamespace(
            hypothesis_label="H2",
            decision="taxonomy_gap",
            selected_cwe_id="",
            cwe_chain=[],
            rejected_cwe_ids=[],
        ),
    ]))
    assert "taxonomy_gap" in second






def test_a_restated_taxonomy_gap_is_accepted_once_it_is_repeated():
    """The rule needs a round of its own, so the retry budget has to hold two.

    Two measured candidates named a record MITRE discourages, were told so, and
    answered taxonomy_gap on the retry — correctly, since the only matching record
    was unmappable. The push-back on that answer then had no attempt left to be
    repeated in, and both candidates failed as agent errors.
    """
    from vdentify.agents.crew import _classification_label_check

    check = _classification_label_check(
        {"H1": "hypothesis-1"}, {"H1": ("CWE-125",)},
    )
    gap = SimpleNamespace(
        findings=[],
        cwe_adjudications=[
            SimpleNamespace(
                hypothesis_label="H1",
                decision="taxonomy_gap",
                selected_cwe_id=None,
                cwe_chain=[],
            ),
        ],
    )

    stated = check(gap)
    repeated = check(gap)

    assert "answered a retained hypothesis with taxonomy_gap" in stated
    assert repeated == ""
