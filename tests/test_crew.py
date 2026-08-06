"""Tests for crew assembly and structured task completion events."""

import json
from io import StringIO
from types import SimpleNamespace

from crewai.task import NOT_SPECIFIED


def test_select_tools_uses_stage_allowlist():
    from vdentify.agents.crew import _select_tools

    tools = [
        SimpleNamespace(name="get_callers"),
        SimpleNamespace(name="get_code_slice"),
        SimpleNamespace(name="unrelated_tool"),
    ]

    selected = _select_tools(tools, {"get_callers"})

    assert [tool.name for tool in selected] == ["get_callers"]


def test_llm_context_strips_internal_evidence_identifiers():
    from vdentify.agents.evidence_binding import strip_internal_evidence_ids

    context = strip_internal_evidence_ids({
        "evidence_id": "internal-root",
        "nested": {
            "evidence_ids": ["internal-child"],
            "conclusion_evidence_ids": ["internal-conclusion"],
            "reasoning": "retained",
        },
    })

    assert context == {"nested": {"reasoning": "retained"}}


def test_deep_analysis_tool_set_matches_surviving_binql_tools():
    from vdentify.agents.crew import DEEP_ANALYSIS_TOOLS

    focused_tools = {
        "get_address_references",
        "get_assembly_diff",
        "get_callers",
        "get_callees",
        "get_code_slice",
        "get_function_types",
        "get_microcode_slice",
        "read_memory",
        "trace_value_flow",
        "verify_call_chain",
    }
    assert DEEP_ANALYSIS_TOOLS == focused_tools


def test_zero_agent_iterations_means_unbounded(monkeypatch):
    import sys

    from vdentify.agents import crew

    monkeypatch.setattr(crew, "get_config_value", lambda name, default: 0)

    assert crew._agent_max_iterations() == sys.maxsize


def test_investigation_task_does_not_presuppose_patch_security_direction():
    from vdentify.agents.crew import INVESTIGATION_TASK_TEMPLATE

    # Normalized because the template is hard-wrapped, so a phrase may span lines.
    template = " ".join(INVESTIGATION_TASK_TEMPLATE.lower().split())
    assert "patch direction is before to after" in template
    assert "do not assume that the candidate contains a weakness" in template
    assert "do not assume that an after-only operation is remediation" in template
    assert "before side is the vulnerable build" not in template
    assert "after side is the fixed build" not in template
    # Object lifetime remains one broad family, without a family-specific playbook.
    assert "object lifetime and reclamation" in template
    assert "object-lifetime or reclamation hypothesis" not in template
    assert "make reclamation possible" not in template
    assert "reclamation can be conditional" not in template
    # A missing tool result does not establish that an invariant family is impossible.
    assert "unresolved is not refuted" in template
    assert "paired publish/unpublish" not in template
    assert "allocation-time check" not in template
    assert "root set" not in template
    assert "use-after-free" not in template
    assert "cwe-416" not in template


def test_investigation_task_keeps_ambiguous_families_evidence_driven():
    """The task must not privilege one implementation pattern over another."""
    from vdentify.agents.crew import INVESTIGATION_TASK_TEMPLATE

    template = " ".join(INVESTIGATION_TASK_TEMPLATE.lower().split())
    assert "several invariant families can fit" in template
    assert "demonstrated effect" in template
    assert "unresolved is not refuted" in template
    assert "pattern similarity alone is insufficient" in template
    assert "missing required semantic edge" in template
    assert "publish/unpublish" not in template


def test_investigation_task_starts_with_structured_changed_operations():
    from vdentify.agents.crew import INVESTIGATION_TASK_TEMPLATE

    template = " ".join(INVESTIGATION_TASK_TEMPLATE.lower().split())

    assert "structured_diff_hunks" in template
    assert "ctree statement and condition roots" in template
    assert "do not inspect a callee's complete body merely because" in template


def test_candidate_scope_block_lists_both_side_identities():
    from vdentify.agents.crew import candidate_scope_block
    from vdentify.schemas.models import FunctionEvidencePair, FunctionSideEvidence

    candidate = FunctionEvidencePair(
        candidate_id="candidate-1",
        similarity=0.5,
        confidence=0.9,
        before=FunctionSideEvidence(
            role="before",
            function_name="parse_chunk",
            function_address="0x1000",
        ),
        after=FunctionSideEvidence(
            role="after",
            function_name="parse_chunk_fixed",
            function_address="0x1020",
        ),
    )

    assert candidate_scope_block(candidate) == (
        "  before.function_name: parse_chunk\n"
        "  before.function_address: 0x1000\n"
        "  after.function_name: parse_chunk_fixed\n"
        "  after.function_address: 0x1020"
    )
    assert "@0x" not in candidate_scope_block(candidate)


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
        "  after.function_name: added_check\n"
        "  after.function_address: 0x2000"
    )


def test_analysis_skills_parse_and_stay_undisclosed_until_loaded():
    # The template names the invariant families but not each one's proof
    # obligations; those are skills so only the procedure the analyst reaches for
    # enters the prompt. Pin that CrewAI can parse them and that discovery alone
    # does not inline the bodies.
    from crewai.skills import discover_skills
    from crewai.skills.models import INSTRUCTIONS

    from vdentify.agents.candidate_analyst import ANALYSIS_SKILLS_ROOT

    skills = discover_skills(ANALYSIS_SKILLS_ROOT)

    assert sorted(skill.frontmatter.name for skill in skills) == [
        "arithmetic-domain-consumer",
        "bounds-capacity-guard",
        "object-lifetime-reclamation",
    ]
    for skill in skills:
        assert skill.disclosure_level < INSTRUCTIONS
        # A description that defers to a selection step the pipeline does not
        # perform would stop the analyst ever loading the procedure.
        assert "deterministic structural evidence selected" not in (
            skill.frontmatter.description
        )


def test_analysis_skills_reach_the_analyst_but_not_the_classifier(monkeypatch):
    # The classifier must not reopen a semantic question the investigation
    # resolved, so investigation procedures belong to the analyst alone.
    from vdentify.agents import candidate_analyst

    monkeypatch.setattr(candidate_analyst, "get_llm", lambda _name: None)

    analyst = candidate_analyst.create_candidate_analyst(
        [], max_iter=5, verbose=False
    )
    classifier = candidate_analyst.create_candidate_classifier(
        max_iter=5, verbose=False
    )

    assert sorted(skill.frontmatter.name for skill in analyst.skills) == [
        "arithmetic-domain-consumer",
        "bounds-capacity-guard",
        "object-lifetime-reclamation",
    ]
    assert not classifier.skills


def test_candidate_guardrail_accepts_a_typed_answer_for_the_named_candidate():
    from vdentify.agents.crew import _candidate_scoped_guardrail

    guardrail = _candidate_scoped_guardrail("candidate-1", "CandidateInvestigation")
    output = SimpleNamespace(pydantic=SimpleNamespace(candidate_id="candidate-1"))

    assert guardrail(output) == (True, output)


def test_candidate_guardrail_asks_again_instead_of_ending_the_run():
    # Both conditions used to raise past kickoff, which discarded every other
    # candidate's completed work over one recoverable formatting slip.
    from vdentify.agents.crew import _candidate_scoped_guardrail

    guardrail = _candidate_scoped_guardrail("candidate-1", "CandidateInvestigation")

    accepted, feedback = guardrail(SimpleNamespace(pydantic=None))
    assert accepted is False
    assert "CandidateInvestigation" in feedback
    assert "candidate-1" in feedback

    accepted, feedback = guardrail(
        SimpleNamespace(pydantic=SimpleNamespace(candidate_id="candidate-2"))
    )
    assert accepted is False
    # The feedback has to name both ids, or the retry cannot tell what to change.
    assert "'candidate-1'" in feedback
    assert "'candidate-2'" in feedback


def test_candidate_guardrail_is_accepted_by_task_construction():
    # crew.py uses PEP 563 string annotations while Task's validator compares the
    # raw annotation object to tuple[bool, Any], so annotating the guardrail's
    # return type makes Task construction fail. Pin that it stays constructible.
    from crewai import Task

    from vdentify.agents.crew import _candidate_scoped_guardrail

    task = Task(
        description="d",
        expected_output="e",
        guardrail=_candidate_scoped_guardrail("candidate-1", "CandidateInvestigation"),
    )

    assert task.guardrail is not None


def test_classification_evidence_uses_content_addressed_manifests():
    from vdentify.agents.crew import _classification_evidence
    from vdentify.schemas.models import (
        EvidenceRequest,
        FunctionEvidencePair,
        TargetedEvidence,
    )

    request = EvidenceRequest(
        kind="value_flow",
        role="before",
        function_name_or_address="copy_field",
        source_instruction_address="0x1010",
        sink_instruction_address="0x1020",
        reason="Classify the demonstrated microcode def-use relationship.",
    )
    code_request = EvidenceRequest(
        kind="code_slice",
        role="after",
        function_name_or_address="copy_field",
        reason="Inspect the patched body.",
    )
    evidence = FunctionEvidencePair(
        candidate_id="candidate",
        similarity=0.5,
        confidence=0.9,
        targeted_evidence=[
            TargetedEvidence(
                request=request,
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
                        }
                    ],
                },
            ),
            TargetedEvidence(
                request=code_request,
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
    code_slice = compact.targeted_evidence[1].payload

    assert value_flow["edge_count"] == 1
    assert value_flow["edges"] == [{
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
    }]
    assert len(value_flow["content_digest"]) == 64
    assert "instruction" not in value_flow["edges"][0]["source"]
    assert "operand" not in value_flow["edges"][0]["sink"]
    assert code_slice["record_counts"] == {"lines": 2}
    assert "lines" not in code_slice
    assert len(code_slice["content_digest"]) == 64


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
                }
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
        CVSS31Metrics,
        SeverityLevel,
        VulnerabilityFinding,
    )

    return VulnerabilityFinding(
        function_name=function_name,
        function_address=function_address,
        hypothesis_id="hypothesis-1",
        vulnerability_type="Buffer Overflow",
        cwe_id="CWE-120",
        root_cause="A caller-controlled length reaches a fixed-size copy.",
        severity=SeverityLevel.MEDIUM,
        cvss_estimate=6.2,
        cvss_metrics=CVSS31Metrics(
            attack_vector="local",
            attack_complexity="low",
            privileges_required="none",
            user_interaction="none",
            scope="unchanged",
            confidentiality="none",
            integrity="none",
            availability="high",
        ),
        exploitability="An oversized argument terminates the process.",
        attack_vectors=["Oversized command-line argument"],
        confidence=0.8,
    )


def _report_crew(*, correlate: bool):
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
        patch.object(
            crew_module, "get_config_value", lambda key, default=None: default
        ),
        patch("vdentify.agents.vuln_analysis.get_llm", return_value=None),
        patch("vdentify.agents.report_writer.get_llm", return_value=None),
    ):
        return crew_module.create_evidence_report_crew(
            diff_result, assessments, correlate=correlate
        )


def _embedded_json(description: str, prefix: str) -> str:
    """Return the one serialized artifact a task description embeds.

    Deterministic artifacts are substituted into the instructions as compact
    ``json.dumps`` output, so each occupies exactly one line.
    """
    return next(
        line for line in description.splitlines() if line.startswith(prefix)
    )


def test_report_crew_runs_correlation_when_a_merge_is_possible():
    crew = _report_crew(correlate=True)

    assert len(crew.tasks) == 2
    assert len(crew.agents) == 2
    # No prebuilt output: the correlation task is executed by its agent.
    assert crew.tasks[0].output is None
    # The assessments are deterministic, so they are substituted into the
    # instructions rather than carried by a placeholder context task.
    assert crew.tasks[0].context is NOT_SPECIFIED
    bundle = json.loads(_embedded_json(crew.tasks[0].description, '{"assessments"'))
    assert [item["candidate_id"] for item in bundle["assessments"]] == [
        "candidate-1",
        "candidate-2",
    ]
    # Provenance keys stay out of the prompt.
    assert '"evidence_id"' not in crew.tasks[0].description


def test_report_crew_substitutes_a_deterministic_correlation_pass_through():
    """With no possible merge the correlator can only echo its input.

    The report task still reads the correlation task's output, so it is filled in
    from the candidate findings rather than paid for with an LLM call.
    """
    crew = _report_crew(correlate=False)

    assert len(crew.tasks) == 1
    assert len(crew.agents) == 1

    correlation_task = crew.tasks[0].context[0]
    assert correlation_task.output is not None
    assert [
        finding.function_name for finding in correlation_task.output.pydantic.findings
    ] == ["parse_record"]
    # Standalone: the pass-through must not invent a cross-function merge.
    assert correlation_task.output.pydantic.findings[0].correlated_from == []
    # Provenance keys stay out of the prompt, as with every other prebuilt context.
    assert '"evidence_id"' not in correlation_task.output.raw
