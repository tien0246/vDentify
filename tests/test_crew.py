"""Tests for crew assembly and structured task completion events."""

import json
from io import StringIO
from types import SimpleNamespace

from crewai.task import NOT_SPECIFIED

ANALYSIS_SKILL_NAMES = [
    "arithmetic-domain-consumer",
    "authenticity-integrity-binding",
    "authorization-state-precondition",
    "bounds-capacity-guard",
    "check-use-resource-stability",
    "initialization-reuse-reset",
    "managed-reachability-root",
    "object-lifetime-reclamation",
    "parser-structural-consistency",
    "resource-consumption-limit",
    "resource-identity-control-sphere",
    "resource-release-accounting",
    "return-status-nullability-contract",
    "synchronization-shared-state",
    "type-tag-agreement",
]
"""The invariant families the analyst may test, one proof-obligation skill each.

This list is the only enumeration of them. The task template used to carry its own
inline list, which meant a family with a skill but no template bullet — or the
reverse — biased the analyst toward whichever set it read first.
"""


def test_select_tools_uses_stage_allowlist():
    from vdentify.agents.crew import _select_tools

    tools = [
        SimpleNamespace(name="get_callers"),
        SimpleNamespace(name="get_pseudocode"),
        SimpleNamespace(name="unrelated_tool"),
    ]

    selected = _select_tools(tools, {"get_callers"})

    assert [tool.name for tool in selected] == ["get_callers"]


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


def test_the_crews_do_not_carry_a_second_tool_result_cache(monkeypatch):
    """Tool answers are retained by the BinQL server, keyed on the query text.

    A CrewAI cache belongs to an agent, the framework gives every copy of an agent a
    fresh handler by design, and one crew is built per candidate round — so it cannot
    span the rounds where a candidate re-asks the same question. Enabling it as well
    would put two mechanisms on one job and imply the round-spanning behaviour lives
    here.
    """
    from vdentify.agents.crew import (
        create_candidate_classification_crew,
        create_candidate_investigation_crew,
    )
    from vdentify.schemas.models import CandidateInvestigation

    _stub_agent_construction(monkeypatch)
    candidate = _labelled_candidate()

    investigation_crew, _task = create_candidate_investigation_crew(candidate, (), [], ())
    classification_crew, _classification_task = create_candidate_classification_crew(
        candidate, CandidateInvestigation(analyses=[]), [],
    )

    assert investigation_crew.cache is False
    assert classification_crew.cache is False


def test_deep_analysis_tool_set_matches_surviving_binql_tools():
    from vdentify.agents.crew import DEEP_ANALYSIS_TOOLS

    focused_tools = {
        "get_address_references",
        "get_assembly_diff",
        "get_callers",
        "get_callees",
        "get_pseudocode",
        "get_function_types",
        "get_microcode_slice",
        "list_local_def_use_edges",
        "summarize_local_def_use_edges",
        "list_call_arguments",
        "read_memory",
        "check_local_microcode_def_use",
        "verify_call_chain",
        "find_call_path",
    }
    assert focused_tools == DEEP_ANALYSIS_TOOLS


def test_zero_agent_iterations_means_unbounded(monkeypatch):
    import sys

    from vdentify.agents import crew

    monkeypatch.setattr(crew, "get_config_value", lambda name, default: 0)

    assert crew._agent_max_iterations() == sys.maxsize


def test_investigation_task_does_not_presuppose_patch_security_direction():
    from vdentify.agents.candidate_analyst import candidate_analyst_prompt_contract
    from vdentify.agents.crew import INVESTIGATION_TASK_TEMPLATE

    # Normalized because the template is hard-wrapped, so a phrase may span lines.
    template = " ".join(INVESTIGATION_TASK_TEMPLATE.lower().split())
    assert "patch direction is before to after" in template
    assert "neither side is presumed vulnerable, fixed, or security-relevant" in template
    assert "after-only storage or capacity operation cannot by itself prove" in template
    assert "before side is the vulnerable build" not in template
    assert "after side is the fixed build" not in template
    # No family-specific playbook: object lifetime is one procedure like any other.
    assert "object-lifetime or reclamation hypothesis" not in template
    assert "make reclamation possible" not in template
    assert "reclamation can be conditional" not in template
    # A missing tool result does not establish that an invariant family is impossible.
    assert "refutation requires contradictory evidence" in template
    assert "paired publish/unpublish" not in template
    assert "allocation-time check" not in template
    assert "root set" not in template
    assert "use-after-free" not in template
    assert "cwe-416" not in template

    backstory = " ".join(candidate_analyst_prompt_contract()["backstory"].lower().split())
    assert "before side is the vulnerable build" not in backstory
    assert "after side is the fixed build" not in backstory
    assert "without assuming that either side is vulnerable" in backstory


def test_the_rejection_rule_names_the_side_the_invariant_is_assessed_on():
    """An unsided rule let a run reject a candidate for having been fixed.

    A FreeRDP candidate allocated from strlen and copied ASN1_STRING_length, and the
    analyst wrote that "the copy exceeds the allocation when the stored length exceeds
    strlen+1". It then emitted no hypothesis, reasoning that the change "narrows rather
    than widens the vulnerable input set and introduces no new causal weakness" — an
    answer to whether the patch adds a weakness, not whether the before side holds one.
    """
    from vdentify.agents.crew import INVESTIGATION_TASK_TEMPLATE

    template = " ".join(INVESTIGATION_TASK_TEMPLATE.split())

    assert "before-side violated operation and effect are established" in template
    assert "after-only storage or capacity operation cannot by itself prove" in template
    assert "Rejection requires cited evidence" in template


def test_investigation_task_keeps_ambiguous_families_evidence_driven():
    """The task must not privilege one implementation pattern over another."""
    from vdentify.agents.crew import INVESTIGATION_TASK_TEMPLATE

    template = " ".join(INVESTIGATION_TASK_TEMPLATE.lower().split())
    assert "competing investigation lenses" in template
    assert "demonstrated effect" in template
    assert "bounded negative results are not negative proof" in template
    assert "rival unresolved explanations" in template
    assert "missing semantic edge" in template
    assert "publish/unpublish" not in template


def test_investigation_task_starts_with_structured_changed_operations():
    from vdentify.agents.crew import INVESTIGATION_TASK_TEMPLATE

    template = " ".join(INVESTIGATION_TASK_TEMPLATE.lower().split())

    assert "structured_diff_hunks" in template
    assert "changed ctree operations" in template
    assert "additional representations only to close a named semantic gap" in template


def test_static_task_prompts_stay_within_their_context_budgets():
    from vdentify.agents.candidate_analyst import CANDIDATE_ANALYST_BACKSTORY
    from vdentify.agents.crew import (
        CLASSIFICATION_TASK_TEMPLATE,
        INVESTIGATION_TASK_TEMPLATE,
    )

    assert len(INVESTIGATION_TASK_TEMPLATE.split()) <= 900
    assert len(CLASSIFICATION_TASK_TEMPLATE.split()) <= 600
    assert len(CANDIDATE_ANALYST_BACKSTORY.split()) <= 250


def test_investigation_task_does_not_duplicate_tool_descriptions():
    from vdentify.agents.crew import INVESTIGATION_TASK_TEMPLATE

    for tool_name in (
        "find_call_path",
        "get_callees",
        "verify_call_chain",
        "list_local_def_use_edges",
        "list_call_arguments",
    ):
        assert tool_name not in INVESTIGATION_TASK_TEMPLATE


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
        "  after.function_name: added_check\n  after.function_address: 0x2000"
    )


def test_the_skill_catalog_is_the_only_enumeration_of_invariant_families():
    """A family named in one place and not the other biases the analyst.

    The template used to list six families inline while the catalog offered the same
    six procedures. Adding a family then meant editing both, and any drift between
    them privileged whichever set the analyst read.
    """
    from vdentify.agents.crew import INVESTIGATION_TASK_TEMPLATE

    template = " ".join(INVESTIGATION_TASK_TEMPLATE.lower().split())

    assert "competing investigation lenses" in template
    assert "{selected_skill_line}" in template
    # Naming any single family in the task would make it the one the analyst reads
    # first, whether or not its procedure fits the evidence.
    for name in ANALYSIS_SKILL_NAMES:
        assert name not in template
    for family in ("bounds or capacity:", "arithmetic domain:", "type or tag agreement"):
        assert family not in template


def test_analysis_skills_parse_as_repository_owned_procedures():
    from crewai.skills import discover_skills
    from crewai.skills.models import INSTRUCTIONS

    from vdentify.agents.candidate_analyst import ANALYSIS_SKILLS_ROOT

    skills = discover_skills(ANALYSIS_SKILLS_ROOT)

    # One procedure per invariant family the task lists. A family without one is
    # tested against generic prose while its siblings carry a documented obligation,
    # which biases the analyst toward the siblings.
    assert sorted(skill.frontmatter.name for skill in skills) == ANALYSIS_SKILL_NAMES
    for skill in skills:
        assert skill.disclosure_level < INSTRUCTIONS
        assert skill.frontmatter.description


def test_the_whole_procedure_catalog_reaches_the_candidate_analyst(monkeypatch):
    # The classifier must not reopen a semantic question the investigation
    # resolved, so investigation procedures belong to the analyst alone.
    from vdentify.agents import candidate_analyst
    from vdentify.agents.analysis_skill_selection import analysis_skill_catalog

    monkeypatch.setattr(candidate_analyst, "get_llm", lambda _name: None)

    analyst = candidate_analyst.create_candidate_analyst(
        [],
        max_iter=5,
        verbose=False,
        selected_skill_ids=("bounds-capacity-guard",),
    )
    classifier = candidate_analyst.create_candidate_classifier(max_iter=5, verbose=False)

    # Selection says where the structure points; it does not decide that nothing
    # else applies. Attaching only the selection left the nine families with no
    # activation rule unreachable even for a candidate that sits in one of them,
    # and no run ever loaded one of those nine — before the selector existed or
    # after it. The prompt names the selection instead.
    assert sorted(skill.frontmatter.name for skill in analyst.skills) == sorted(
        analysis_skill_catalog(),
    )
    from crewai.skills.models import INSTRUCTIONS

    levels = {
        skill.frontmatter.name: skill.disclosure_level for skill in analyst.skills
    }
    assert levels["bounds-capacity-guard"] >= INSTRUCTIONS
    assert all(
        level < INSTRUCTIONS
        for name, level in levels.items()
        if name != "bounds-capacity-guard"
    )
    assert next(
        skill for skill in analyst.skills
        if skill.frontmatter.name == "bounds-capacity-guard"
    ).instructions
    assert all(skill.frontmatter.description for skill in analyst.skills)
    assert not classifier.skills


def test_selected_procedures_are_preloaded_not_reloadable(monkeypatch):
    from vdentify.agents.crew import create_candidate_investigation_crew

    _stub_agent_construction(monkeypatch)
    selected = ("bounds-capacity-guard", "managed-reachability-root")
    _crew, task = create_candidate_investigation_crew(
        _labelled_candidate(),
        (),
        [],
        (),
        selected_skill_ids=selected,
    )

    assert "pre-activated" in task.description
    assert "Evaluate every selected procedure" in task.description
    assert "competing investigation lenses" in task.description
    # Pre-activated procedures reach the context at INSTRUCTIONS disclosure, so a
    # load_skill call for one only burns a tool call and reports the skill as
    # unavailable; the loader stays for unselected metadata-level procedures.
    assert "already fully loaded" in task.description
    assert "do not call load_skill for them" in task.description
    assert "load_skill only serves unselected metadata-level procedures" in task.description


def test_every_selected_procedure_requires_a_hypothesis_or_refutation():
    from vdentify.agents.crew import _investigation_label_check

    check = _investigation_label_check(
        {},
        {},
        selected_skill_ids=("managed-reachability-root",),
    )
    uncovered = SimpleNamespace(
        weakness_hypotheses=[],
        hypothesis_refutations=[],
        procedure_refutations=[],
    )
    refuted = SimpleNamespace(
        weakness_hypotheses=[],
        hypothesis_refutations=[],
        procedure_refutations=[
            SimpleNamespace(procedure_id="managed-reachability-root"),
        ],
    )

    assert "Missing: managed-reachability-root" in check(uncovered)
    assert check(refuted) == ""


def test_an_absence_of_evidence_record_covers_its_selected_procedure():
    """Missing representations stay recorded, but as open coverage, not dismissal.

    The round that produced the observed false negative refuted
    managed-reachability-root for absence of evidence and emitted no hypothesis.
    Rejecting that record here would force a retry loop; accepting it keeps the
    coverage gate satisfied while ``validate_conclusion`` and the deterministic
    frontier keep the procedure open.
    """
    from vdentify.agents.crew import _investigation_label_check

    check = _investigation_label_check(
        {},
        {},
        selected_skill_ids=("managed-reachability-root",),
    )
    covered = SimpleNamespace(
        weakness_hypotheses=[],
        hypothesis_refutations=[],
        procedure_refutations=[
            SimpleNamespace(
                procedure_id="managed-reachability-root",
                evidence_kind="absence_of_evidence",
            ),
        ],
    )

    assert check(covered) == ""


def test_investigation_task_states_the_refutation_kinds():
    from vdentify.agents.crew import INVESTIGATION_TASK_TEMPLATE

    template = " ".join(INVESTIGATION_TASK_TEMPLATE.lower().split())

    assert "contradictory_evidence" in template
    assert "absence_of_evidence" in template
    assert "keeps open and never treats" in template


def _stub_agent_construction(monkeypatch):
    """Let the crew builders run without an endpoint or a loaded config."""
    from vdentify.agents import candidate_analyst, crew

    monkeypatch.setattr(candidate_analyst, "get_llm", lambda _name: None)
    monkeypatch.setattr(crew, "get_config_value", lambda _name, default=None: default)


def _labelled_candidate():
    from vdentify.schemas.models import (
        EvidenceReference,
        FunctionEvidencePair,
        FunctionSideEvidence,
        SemanticChangeInstance,
        SemanticChangeUnit,
    )

    def one_side(role: str):
        return FunctionSideEvidence(
            role=role,
            function_name="copy_field",
            function_address="0x1000",
            code_reference=EvidenceReference(
                evidence_id=f"{role}-code-DIGEST",
                role=role,
                function_name="copy_field",
                function_address="0x1000",
                kind="decompiled_code",
            ),
        )

    return FunctionEvidencePair(
        candidate_id="CANDIDATE-DIGEST",
        similarity=0.9,
        confidence=0.9,
        before=one_side("before"),
        after=one_side("after"),
        change_units=[
            SemanticChangeUnit(
                change_id=f"CHANGE-DIGEST-{index}",
                fingerprint=f"FINGERPRINT-DIGEST-{index}",
                instances=[SemanticChangeInstance(candidate_id="CANDIDATE-DIGEST")],
                occurrence_count=1,
                provenance="normalized_ctree",
            )
            for index in (1, 2)
        ],
    )


def test_llm_evidence_context_omits_internal_skill_selection_signals():
    from vdentify.agents.crew import _labelled_evidence_context
    from vdentify.schemas.labels import change_labels
    from vdentify.schemas.models import CodeDiffHunk, StructuredSignalProfile

    candidate = _labelled_candidate()
    candidate.structured_diff_hunks = [
        CodeDiffHunk(
            before_start=1,
            before_end=1,
            after_start=1,
            after_end=1,
            lines=["after: changed operation"],
            selection_signals=[
                StructuredSignalProfile(
                    side="after",
                    signals=["control", "memory_access"],
                    operation_count=1,
                ),
            ],
        ),
    ]

    context = _labelled_evidence_context(
        candidate,
        change_labels(candidate.change_units),
    )

    assert "selection_signals" not in context["structured_diff_hunks"][0]


def test_investigation_prompt_carries_labels_and_leaks_no_digest(monkeypatch):
    """The end-to-end check that no built prompt contains a pipeline identifier.

    Every other test here reads a template or a helper in isolation. This is the only
    one that renders what the analyst actually receives, so it is also what catches a
    template placeholder that no builder substitutes.
    """
    from vdentify.agents.crew import create_candidate_investigation_crew
    from vdentify.schemas.models import HypothesisRevision

    _stub_agent_construction(monkeypatch)
    candidate = _labelled_candidate()
    prior = HypothesisRevision(
        hypothesis_id="PRIOR-HYPOTHESIS-DIGEST",
        action="support",
        invariant="The destination must stay inside its allocated object.",
        causal_operation="copies a caller-supplied length",
        demonstrated_effect="writes past the destination object",
        causal_chain=["The before side reaches memcpy and the terminator writes."],
        chain_terminal_cwe_id="CWE-787",
        candidate_cwe_ids=["CWE-787"],
    )

    _crew, task = create_candidate_investigation_crew(candidate, (), [], (prior,))

    # The round is asked where each carried chain ends, so the carried claim has
    # to show the answer it already gave. Rendering the chain without it left the
    # history looking like nobody was ever asked.
    assert '"chain_terminal_cwe_id": "CWE-787"' in task.description

    for digest in (
        "CANDIDATE-DIGEST",
        "CHANGE-DIGEST-1",
        "FINGERPRINT-DIGEST-1",
        "PRIOR-HYPOTHESIS-DIGEST",
        "before-code-DIGEST",
    ):
        assert digest not in task.description
    assert '"label": "H1"' in task.description
    assert '"label": "C1"' in task.description
    assert '"label": "C2"' in task.description
    # The closed set is stated in prose too, so the analyst never has to infer it.
    assert "C1, C2" in task.description


def test_classification_picks_the_record_a_established_condition_matches():
    """Anchoring on the proposal stopped a run at the parent of what it established.

    A hypothesis proposed only the out-of-bounds-write base, then its own adjudication
    wrote that the wrap "shrinks the heap allocation" before the write. The heap-specific
    record was in the supplied reference as a child of the proposed one, and the rationale
    given for the broader choice was that no alternative had been proposed.
    """
    from vdentify.agents.crew import CLASSIFICATION_TASK_TEMPLATE

    template = " ".join(CLASSIFICATION_TASK_TEMPLATE.split())

    assert "condition that distinguishes it" in template
    assert "definition and abstraction best match" in template
    assert "distinctive weakness mechanism sufficient to identify that CWE" in template


def test_classification_splits_a_composite_record_into_chain_layers():
    """A record spanning mechanism and consequence is two layers, not one finding.

    A run established the write lands outside the allocation 26 times, proposed both the
    heap-overflow record and the integer-overflow-to-buffer-overflow chain record, and
    selected the chain. The two are not parent and child, so the more-specific rule does
    not separate them. cwe_chain now carries both layers separately, which is what the
    composite record was standing in for.
    """
    from vdentify.agents.crew import CLASSIFICATION_TASK_TEMPLATE

    template = " ".join(CLASSIFICATION_TASK_TEMPLATE.split())

    assert "distinct weakness layers" in template
    assert "record them in cwe_chain" in template
    assert "Roles are semantic positions, not mandatory slots" in template


def test_classification_selects_the_most_downstream_demonstrated_weakness():
    """The headline record is the impact the chain reached, not its root cause.

    Selecting the invariant record turned a chain running from an unvalidated quantity
    through an inconsistent size calculation to a heap write into a report about input
    validation, which is the layer with the least to say about what the change guarded.
    """
    from vdentify.agents.crew import CLASSIFICATION_TASK_TEMPLATE

    template = " ".join(CLASSIFICATION_TASK_TEMPLATE.split())

    assert "select the most downstream demonstrated reportable layer" in template
    assert "Emit only demonstrated layers" in template


def test_classification_keeps_chain_layers_out_of_the_rejected_alternatives():
    """A root cause preserved in the chain was never a reading that lost."""
    from vdentify.agents.crew import CLASSIFICATION_TASK_TEMPLATE

    template = " ".join(CLASSIFICATION_TASK_TEMPLATE.split())

    assert "never put a retained chain layer in rejected_cwe_ids" in template
    assert "Compare all proposed alternatives not retained in cwe_chain" in template


def test_investigation_keeps_distinct_chain_layers_in_one_hypothesis():
    """Splitting layers into rival hypotheses loses all but one at the gate.

    Two hypotheses naming the same semantic change are competing readings of one edit,
    and the deterministic gate keeps only the better-supported. A chain whose layers were
    emitted as separate hypotheses therefore arrives at the report as a single layer.
    """
    from vdentify.agents.crew import INVESTIGATION_TASK_TEMPLATE

    template = " ".join(INVESTIGATION_TASK_TEMPLATE.split())

    assert "distinct established layers of one causal chain belong in one hypothesis" in template
    assert "Rival unresolved hypotheses may share a change" in template


def test_bounds_asks_where_the_object_lives():
    """The same access beyond the same extent is a different weakness per storage."""
    bodies = _skill_bodies()
    body = bodies["bounds-capacity-guard"]

    assert "State where it lives when the evidence shows that too" in body
    assert "an allocator or reallocator call, a frame slot, a static object" in body
    assert "a different weakness depending on the storage" in body


def test_classification_prompt_carries_labels_and_leaks_no_digest(monkeypatch):
    from vdentify.agents.crew import create_candidate_classification_crew
    from vdentify.schemas.models import CandidateInvestigation, WeaknessHypothesis

    _stub_agent_construction(monkeypatch)
    candidate = _labelled_candidate()
    hypothesis = WeaknessHypothesis(
        evidence_status="supported",
        invariant="The destination must stay inside its allocated object.",
        causal_operation="copies a caller-supplied length",
        demonstrated_effect="writes past the destination object",
        exploitation_primitive="Write beyond the destination object boundary.",
        causal_chain=[
            "The caller controls the copy length.",
            "The copy writes beyond the destination object.",
        ],
        candidate_cwe_ids=["CWE-787"],
        evidence_ids=["before-code-evidence"],
    )
    investigation = CandidateInvestigation(
        candidate_id=candidate.candidate_id,
        analyses=[],
        weakness_hypotheses=[hypothesis],
    )

    _crew, task = create_candidate_classification_crew(
        candidate, investigation, "CWE-787: Out-of-bounds Write",
    )

    for digest in (
        "CANDIDATE-DIGEST",
        "CHANGE-DIGEST-1",
        hypothesis.hypothesis_id,
    ):
        assert digest not in task.description
    assert '"label": "H1"' in task.description
    assert "all proposed alternatives not retained in cwe_chain:\nH1" in task.description


def test_unresolved_evidence_does_not_force_taxonomy_generalization():
    from vdentify.agents.crew import CLASSIFICATION_TASK_TEMPLATE

    template = " ".join(CLASSIFICATION_TASK_TEMPLATE.split())

    assert "CWE identity and evidence completeness are separate decisions" in template
    assert "execution witness needed to fully support the vulnerability" in template
    assert "pipeline preserves that incompleteness in analysis_status" in template
    assert "missing condition prevents distinguishing whether that weakness exists" in template
    assert "Never use an empty string as selected_cwe_id" in template


def test_a_rejected_classification_is_restated_to_the_round_that_retries_it(monkeypatch):
    """The retry is told what its own last answer failed on.

    A dropped finding costs a round, and the retry used to receive exactly the
    inputs that produced the dropped answer: one measured candidate rebuilt a
    byte-identical classification prompt in rounds one and three and was dropped
    for naming a Pillar both times.
    """
    from vdentify.agents.crew import create_candidate_classification_crew
    from vdentify.schemas.models import CandidateInvestigation, WeaknessHypothesis

    _stub_agent_construction(monkeypatch)
    candidate = _labelled_candidate()
    investigation = CandidateInvestigation(
        candidate_id=candidate.candidate_id,
        analyses=[],
        weakness_hypotheses=[
            WeaknessHypothesis(
                evidence_status="supported",
                invariant="The destination must stay inside its allocated object.",
                causal_operation="copies a caller-supplied length",
                demonstrated_effect="writes past the destination object",
                exploitation_primitive="Write beyond the destination object boundary.",
                causal_chain=[
                    "The caller controls the copy length.",
                    "The copy writes beyond the destination object.",
                ],
                candidate_cwe_ids=["CWE-787"],
                evidence_ids=["before-code-evidence"],
            ),
        ],
    )
    rejection = "copy_field CWE-664 (hypothesis h1): names a Pillar abstraction"

    _crew, retried = create_candidate_classification_crew(
        candidate,
        investigation,
        "CWE-787: Out-of-bounds Write",
        (rejection,),
    )
    _crew, first = create_candidate_classification_crew(
        candidate, investigation, "CWE-787: Out-of-bounds Write",
    )

    assert rejection in retried.description
    # The verdict is on the answer, so the first attempt is never told about one.
    assert rejection not in first.description
    assert retried.description != first.description


class TestChainTerminalScope:
    """A chain that reaches an operation must put that operation in scope.

    ``candidate_cwe_ids`` decides what the classification stage may select. A
    measured round wrote a chain ending "reaches memcpy followed by terminator
    and, in pattern mode, marker writes through the selected in-place region"
    and proposed ``['CWE-20']`` — input validation — so the stage could report
    only the parser. Across six archived attempts on that candidate the expected
    write record never entered scope at all.
    """

    @staticmethod
    def _hypothesis(**overrides):
        from vdentify.schemas.models import WeaknessHypothesis

        fields = {
            "evidence_status": "supported",
            "invariant": "The destination must stay inside its allocated object.",
            "causal_operation": "copies a length derived from a divergent cursor",
            "exploitation_primitive": "Write beyond the destination object extent.",
            "demonstrated_effect": "writes past the destination object",
            "causal_chain": [
                "The guard compares the decoded length against a derived span.",
                "The before side reaches memcpy and the terminator writes.",
            ],
            "candidate_cwe_ids": ["CWE-20"],
            "chain_terminal_cwe_id": "CWE-787",
        }
        fields.update(overrides)
        return WeaknessHypothesis(**fields)

    def test_the_terminal_record_joins_the_scope_it_was_left_out_of(self):
        hypothesis = self._hypothesis()

        assert hypothesis.candidate_cwe_ids == ["CWE-20", "CWE-787"]

    def test_a_terminal_already_proposed_is_not_repeated(self):
        hypothesis = self._hypothesis(candidate_cwe_ids=["CWE-787", "CWE-20"])

        assert hypothesis.candidate_cwe_ids == ["CWE-787", "CWE-20"]

    def test_the_answer_is_canonicalized_like_every_other_record(self):
        hypothesis = self._hypothesis(chain_terminal_cwe_id="cwe-0787")

        assert hypothesis.chain_terminal_cwe_id == "CWE-787"
        assert hypothesis.candidate_cwe_ids == ["CWE-20", "CWE-787"]

    def test_a_chain_without_a_terminal_record_is_sent_back(self):
        from vdentify.agents.crew import _investigation_label_check

        check = _investigation_label_check({}, {})
        typed = SimpleNamespace(
            weakness_hypotheses=[self._hypothesis(chain_terminal_cwe_id="")],
            hypothesis_refutations=[],
        )

        message = check(typed)

        assert "chain_terminal_cwe_id" in message
        assert "memcpy" in message

    def test_an_unresolved_hypothesis_with_no_frontier_is_sent_back(self):
        from vdentify.agents.crew import _investigation_label_check

        check = _investigation_label_check({}, {})
        typed = SimpleNamespace(
            weakness_hypotheses=[self._hypothesis(causal_chain=[], chain_terminal_cwe_id="")],
            hypothesis_refutations=[],
        )

        message = check(typed)

        assert "frontier_requests" in message

    def test_an_unresolved_hypothesis_with_a_frontier_is_accepted(self):
        from vdentify.agents.crew import _investigation_label_check

        check = _investigation_label_check({}, {})
        typed = SimpleNamespace(
            weakness_hypotheses=[
                SimpleNamespace(
                    invariant="The relationship remains unresolved.",
                    refines="",
                    evidence_status="unresolved",
                    causal_chain=[],
                    chain_terminal_cwe_id="",
                    change_labels=[],
                    frontier_requests=[object()],
                ),
            ],
            hypothesis_refutations=[],
        )

        assert check(typed) == ""

    def test_the_answer_survives_the_ledger_the_next_round_reads(self):
        """The carried claim keeps the answer the round it came from gave.

        The ledger stores revisions, and the round that follows is asked the
        question again about every claim it carries. A revision that could not
        hold the answer made each next round inherit a chain with nobody's
        answer attached, so the guardrail blocked it and paid for a retry.
        A measured run blocked this way in five of five rounds, on the same
        hypothesis every time.
        """
        from vdentify.schemas.models import HypothesisRevision

        hypothesis = self._hypothesis()

        revision = HypothesisRevision.model_validate(hypothesis.model_dump(mode="json"))

        assert revision.chain_terminal_cwe_id == "CWE-787"


def test_an_incomplete_hypothesis_is_offered_no_classification_label(monkeypatch):
    """A finding named from it would be discarded by the gate after the rounds end.

    The label set is closed, so withholding the label is what stops the classifier
    from spending the candidate on a claim the report cannot carry.
    """
    from vdentify.agents.crew import create_candidate_classification_crew
    from vdentify.schemas.models import CandidateInvestigation, WeaknessHypothesis

    _stub_agent_construction(monkeypatch)
    candidate = _labelled_candidate()
    investigation = CandidateInvestigation(
        candidate_id=candidate.candidate_id,
        analyses=[],
        weakness_hypotheses=[
            WeaknessHypothesis(
                evidence_status="supported",
                invariant="The destination must stay inside its allocated object.",
                causal_operation="copies a caller-supplied length",
                demonstrated_effect="writes past the destination object",
                candidate_cwe_ids=["CWE-787"],
            ),
        ],
    )

    _crew, task = create_candidate_classification_crew(
        candidate, investigation, "CWE-787: Out-of-bounds Write",
    )

    assert "all proposed alternatives not retained in cwe_chain:\n(none)" in task.description


def test_labelled_evidence_context_names_change_units_by_label_not_digest():
    from vdentify.agents.crew import _labelled_evidence_context
    from vdentify.schemas.labels import change_labels
    from vdentify.schemas.models import (
        FunctionEvidencePair,
        SemanticChangeInstance,
        SemanticChangeUnit,
    )

    candidate = FunctionEvidencePair(
        candidate_id="candidate-digest",
        similarity=0.9,
        confidence=0.9,
        change_units=[
            SemanticChangeUnit(
                change_id="change-digest",
                fingerprint="fingerprint-digest",
                instances=[SemanticChangeInstance(candidate_id="candidate-digest")],
                occurrence_count=1,
                provenance="normalized_ctree",
            ),
        ],
    )

    context = _labelled_evidence_context(candidate, change_labels(candidate.change_units))
    rendered = json.dumps(context)

    assert context["change_units"][0]["label"] == "C1"
    # A change_id is a full sha256 and a fingerprint another; neither says anything
    # the analyst can act on, and both are exactly what comes back mis-transcribed.
    for digest in ("change-digest", "fingerprint-digest", "candidate-digest"):
        assert digest not in rendered


def test_labelled_investigation_context_names_each_hypothesis_by_label():
    from vdentify.agents.crew import _labelled_investigation_context
    from vdentify.schemas.labels import hypothesis_labels
    from vdentify.schemas.models import CandidateInvestigation, WeaknessHypothesis

    def hypothesis(effect: str) -> WeaknessHypothesis:
        return WeaknessHypothesis(
            evidence_status="supported",
            invariant="The destination must stay inside its allocated object.",
            causal_operation="copies a caller-supplied length",
            demonstrated_effect=effect,
            candidate_cwe_ids=["CWE-787"],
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
        "work_order_json",
        "prior_hypothesis_json",
        "change_label_line",
        "selected_skill_line",
    }
    assert placeholders(CLASSIFICATION_TASK_TEMPLATE) == {
        "scope_block",
        "evidence_json",
        "investigation_json",
        "cwe_reference",
        "hypothesis_label_line",
        "gate_rejection_line",
    }


def test_task_templates_never_ask_for_a_pipeline_identifier():
    from vdentify.agents.crew import (
        CLASSIFICATION_TASK_TEMPLATE,
        INVESTIGATION_TASK_TEMPLATE,
    )

    for template in (INVESTIGATION_TASK_TEMPLATE, CLASSIFICATION_TASK_TEMPLATE):
        for identifier in ("candidate_id", "hypothesis_id", "change_id", "evidence_id"):
            assert identifier not in template


def _investigation_output(hypotheses=(), refutations=()):
    return SimpleNamespace(
        pydantic=SimpleNamespace(
            weakness_hypotheses=list(hypotheses),
            hypothesis_refutations=list(refutations),
        ),
    )


def test_typed_output_guardrail_accepts_an_answer_whose_labels_all_resolve():
    from vdentify.agents.crew import (
        _investigation_label_check,
        _typed_output_guardrail,
    )

    guardrail = _typed_output_guardrail(
        "CandidateInvestigation",
        _investigation_label_check({"H1": "digest-a"}, {"C1": "change-a"}),
    )
    output = _investigation_output(
        hypotheses=[
            SimpleNamespace(
                refines="H1",
                change_labels=["C1"],
                invariant="i",
                evidence_status="supported",
            ),
        ],
        refutations=[SimpleNamespace(hypothesis_label="H1")],
    )

    assert guardrail(output) == (True, output)


def test_typed_output_guardrail_asks_again_instead_of_ending_the_run():
    # Both conditions used to raise past kickoff, which discarded every other
    # candidate's completed work over one recoverable transcription slip.
    from vdentify.agents.crew import (
        _investigation_label_check,
        _typed_output_guardrail,
    )

    guardrail = _typed_output_guardrail(
        "CandidateInvestigation",
        _investigation_label_check({"H1": "digest-a"}, {"C1": "change-a"}),
    )

    accepted, feedback = guardrail(SimpleNamespace(pydantic=None))
    assert accepted is False
    assert "CandidateInvestigation" in feedback

    accepted, feedback = guardrail(
        _investigation_output(refutations=[SimpleNamespace(hypothesis_label="H7")]),
    )
    assert accepted is False
    # The feedback has to name the offending label and the closed set it came from,
    # or the retry cannot tell what to change.
    assert "H7" in feedback
    assert "H1" in feedback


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


def test_a_structured_answer_still_has_to_satisfy_the_label_checks():
    from vdentify.agents.crew import (
        _investigation_label_check,
        _typed_output_guardrail,
    )
    from vdentify.schemas.models import CandidateInvestigation, HypothesisRefutation

    class _Llm:
        def call(self, messages, response_model=None):
            return CandidateInvestigation(
                analyses=[],
                hypothesis_refutations=[
                    HypothesisRefutation(
                        hypothesis_label="H7",
                        hypothesis_id="hypothesis-7",
                        reason="The cited body contradicts the claimed step.",
                    ),
                ],
                conclusion="rejected",
                conclusion_reason="The before side upholds the invariant.",
            )

    guardrail = _typed_output_guardrail(
        "CandidateInvestigation",
        _investigation_label_check({"H1": "digest-a"}, {"C1": "change-a"}),
        model=CandidateInvestigation,
        agent=SimpleNamespace(llm=_Llm()),
    )

    accepted, feedback = guardrail(SimpleNamespace(pydantic=None, raw="**H7 is refuted.**"))

    assert accepted is False
    assert "H7" in feedback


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


def test_typed_output_guardrail_rejects_an_unknown_semantic_change_label():
    from vdentify.agents.crew import (
        _investigation_label_check,
        _typed_output_guardrail,
    )

    guardrail = _typed_output_guardrail(
        "CandidateInvestigation",
        _investigation_label_check({}, {"C1": "change-a"}),
    )

    accepted, feedback = guardrail(
        _investigation_output(
            hypotheses=[SimpleNamespace(refines="", change_labels=["C4"], invariant="i")],
        ),
    )
    assert accepted is False
    assert "C4" in feedback
    assert "C1" in feedback


def test_typed_output_guardrail_requires_a_hypothesis_to_name_its_change():
    # change_labels is what CandidatePipeline._gate_findings reads as "the changes
    # this finding claims". A hypothesis naming none cannot be attributed to any
    # edit, so it is caught here rather than losing a round downstream.
    from vdentify.agents.crew import (
        _investigation_label_check,
        _typed_output_guardrail,
    )

    guardrail = _typed_output_guardrail(
        "CandidateInvestigation",
        _investigation_label_check({}, {"C1": "change-a"}),
    )

    accepted, feedback = guardrail(
        _investigation_output(
            hypotheses=[SimpleNamespace(refines="", change_labels=[], invariant="unbounded copy")],
        ),
    )
    assert accepted is False
    assert "change_labels" in feedback
    assert "unbounded copy" in feedback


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
            findings=[SimpleNamespace(hypothesis_label="", cwe_id="CWE-787")],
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
        patch.object(crew_module, "get_config_value", lambda key, default=None: default),
        patch("vdentify.agents.report_writer.get_llm", return_value=None),
    ):
        return crew_module.create_evidence_report_crew(diff_result, assessments)


def _embedded_json(description: str, prefix: str) -> str:
    """Return the one serialized artifact a task description embeds.

    Deterministic artifacts are substituted into the instructions as compact
    ``json.dumps`` output, so each occupies exactly one line.
    """
    return next(line for line in description.splitlines() if line.startswith(prefix))


def test_report_crew_contains_only_the_report_writer():
    crew = _report_crew()

    assert len(crew.tasks) == 1
    assert len(crew.agents) == 1
    assert crew.tasks[0].context is NOT_SPECIFIED
    findings = json.loads(_embedded_json(crew.tasks[0].description, '{"findings"'))
    assert [finding["function_name"] for finding in findings["findings"]] == [
        "parse_record",
    ]
    for key in ('"evidence_id"', '"hypothesis_id"', '"candidate_id"'):
        assert key not in crew.tasks[0].description


def test_unguarded_report_task_states_the_json_output_requirement():
    """Report writing has no guardrail to re-prompt it.

    The investigation and classification tasks recover from an unparseable answer
    through _typed_output_guardrail. The report task cannot, so it carries the
    constraint directly.
    """
    from vdentify.agents.tasks import JSON_OUTPUT_CONSTRAINT

    crew = _report_crew()

    for task in crew.tasks:
        assert JSON_OUTPUT_CONSTRAINT in task.description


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


def test_investigation_task_permits_an_empty_hypothesis_list():
    """Reporting nothing must read as an allowed answer, not a failure to answer.

    "Emit one WeaknessHypothesis per plausible causal primitive" states no minimum,
    but paired with the type's name and an expected output naming hypotheses it reads
    as pressure to produce at least one claim for every candidate.
    """
    from vdentify.agents.crew import INVESTIGATION_TASK_TEMPLATE

    template = " ".join(INVESTIGATION_TASK_TEMPLATE.lower().split())

    assert "return candidateinvestigation according to its schema" in template
    assert (
        "only positively refuted procedures with no hypothesis and no request make it rejected"
        in template
    )
    assert (
        "a concrete operation plus a plausible invariant relationship may remain unresolved"
        in template
    )
    assert "emit one weaknesshypothesis per plausible causal primitive" not in template


def test_investigation_task_asks_for_object_extent_only_where_it_applies():
    """An unconditional extent demand pulls every family toward memory analysis.

    Bounds and lifetime hypotheses turn on an object's extent; authorization, state,
    and type-agreement hypotheses do not. The per-family obligation lives in
    bounds-capacity-guard, so the core task states the condition instead.
    """
    from vdentify.agents.crew import INVESTIGATION_TASK_TEMPLATE

    template = " ".join(INVESTIGATION_TASK_TEMPLATE.lower().split())

    assert (
        "identify object extent only for hypotheses whose semantics depend on an extent"
        in template
    )
    assert "state the extent of the object the operation accesses" not in template


def test_investigation_task_generalizes_its_do_not_infer_rule():
    """Listing lifetime-shaped operations primes the family it means to guard against."""
    from vdentify.agents.crew import INVESTIGATION_TASK_TEMPLATE

    template = " ".join(INVESTIGATION_TASK_TEMPLATE.lower().split())

    assert "do not infer semantics from names, familiar patch shapes, constants" in template
    for primed in ("ownership operation", "bookkeeping operation", "allocator, callback"):
        assert primed not in template


def test_investigation_closes_tool_answerable_missing_items_before_finalizing():
    from vdentify.agents.crew import INVESTIGATION_TASK_TEMPLATE

    template = " ".join(INVESTIGATION_TASK_TEMPLATE.split())

    assert "inspect every item you would place in missing" in template
    assert "current candidate or a directly named helper" in template
    assert "do not state that a helper's body is missing" in template
    assert "read next_start_line before following indirect callees" in template
    assert "producers, span operations, and later consumers" in template
    assert "iteration budget is exhausted" in template
    assert "translate a canonical helper through after_function_aliases" in template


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


def _skill_bodies() -> dict[str, str]:
    """Each skill's text with hard wrapping normalized away."""
    from vdentify.agents.candidate_analyst import analysis_skill_contract

    return {name: " ".join(body.split()) for name, body in analysis_skill_contract().items()}


class TestAnalysisSkillObligations:
    """Every skill states obligations the family it names can actually carry.

    A skill is the only family-specific text that reaches the analyst, so an
    obligation that is too strict, too loose, or aimed at the wrong family steers the
    hypothesis it was meant to discipline.
    """

    def test_every_skill_defers_classification_and_admits_unresolved(self):
        for name, body in _skill_bodies().items():
            assert "Do not assign a classification." in body, name
            assert "unresolved" in body, name
            # Taxonomy belongs to the classification stage; a skill naming a record
            # would let the investigation pre-empt it.
            assert "CWE" not in body, name

    def test_arithmetic_domain_names_a_zero_divisor_not_any_zero_operand(self):
        body = _skill_bodies()["arithmetic-domain-consumer"]

        assert "zero divisor" in body
        assert "or a zero operand." not in body
        # A deliberate sign change is not a domain violation.
        assert "unintended sign conversion" in body
        assert "sign change, or a zero" not in body

    def test_authorization_links_by_semantics_not_by_storage_identity(self):
        """A role read from a session governs an operation on an unrelated object.

        Requiring the check and the operation to touch the same storage rejects most
        real authorization checks, and two reads of one field prove no relation.
        """
        body = _skill_bodies()["authorization-state-precondition"]

        assert "by object identity, principal identity, capability, state transition" in body
        assert "Storage identity is neither required nor sufficient" in body
        assert "the same storage the check reads is the storage" not in body

    def test_authorization_does_not_claim_to_prove_lock_protection(self):
        """Establishing a precondition and holding one across an interval differ.

        Domination can settle a local state guard; lock protection additionally needs
        identity, a successful acquire, continued hold, no intervening release, and
        atomicity semantics — none of which this procedure establishes.
        """
        body = _skill_bodies()["authorization-state-precondition"]

        assert "sequence number, or lock" not in body
        assert "held across" in body
        assert "nothing releases it in between" in body

    def test_bounds_requires_the_guard_to_dominate_the_claimed_access(self):
        """Ordering in the text is not coverage.

        A guard can sit on another branch, check a different value, or cover one of
        several accesses.
        """
        body = _skill_bodies()["bounds-capacity-guard"]

        assert "dominates the claimed access on every path the hypothesis covers" in body
        assert "the value it checks is the value that access uses" in body
        assert "a before-side path to the access on which no constraint" in body
        # Reachability must stay control flow: an undefined reading sent a run hunting
        # external influence in callers and cost it the extent claim.
        assert "reachable before-side path" not in body

    def test_initialization_is_neutral_about_an_unavailable_result(self):
        """This family is the one where absence of evidence reads both ways.

        Elsewhere the rule is "absence is not proof of safety". Here the mirror image
        matters too: an unproven write must not support an uninitialized-read claim.
        """
        body = _skill_bodies()["initialization-reuse-reset"]

        assert "neither that the storage was written nor that it was not" in body

    def test_lifetime_requires_a_post_boundary_use_not_just_control_flow(self):
        body = _skill_bodies()["object-lifetime-reclamation"]

        assert "Continued control flow alone does not establish a post-boundary use" in body
        assert "continued execution in its owning context after that boundary" not in body

    def test_lifetime_does_not_presuppose_the_after_side_is_a_fix(self):
        """The task forbids assuming an after-only operation is remediation.

        A skill that asks how the after side "restores the missing protection"
        presupposes the protection was missing and the hypothesis correct.
        """
        body = _skill_bodies()["object-lifetime-reclamation"]

        assert "Do not assume that the changed operation is remediation" in body
        assert "restores the missing protection" not in body

    def test_type_agreement_excludes_extent_and_control_flow_discriminants(self):
        """A length prefix governs extent; a function-pointer slot is a target.

        Listing them pulled bounds and control-flow cases into the type/tag family.
        """
        body = _skill_bodies()["type-tag-agreement"]

        assert "A length prefix normally governs extent" in body
        assert "a length prefix, a virtual or function-pointer slot" not in body
        assert "variant selector, union selector" in body

    def test_arithmetic_and_bounds_state_their_shared_boundary(self):
        """One numeric value reaching a memory access is one causal claim by default."""
        bodies = _skill_bodies()

        for name in ("arithmetic-domain-consumer", "bounds-capacity-guard"):
            assert "separate primitives" in bodies[name], name
        assert "retain both as unresolved rivals" in bodies["bounds-capacity-guard"]

    def test_bounds_reachability_is_control_flow_not_attacker_reach(self):
        """Undefined "reachable" sent a run to callers hunting external influence.

        It spent its requests on a caller, recorded that no externally influenced input was
        shown to exceed the threshold, and reported the numeric conversion — while a run on
        identical evidence that stayed on the local terminator write established the extent
        violation.
        """
        body = _skill_bodies()["bounds-capacity-guard"]

        assert (
            "Reachability in obligations 3 and 4 is control flow inside the changed function"
            in body
        )
        assert "a question about exploitability, not about the extent" in body
        assert "rather than gating the claim" in body

    def test_bounds_prefers_an_access_the_evidence_reaches(self):
        """One value can reach several accesses, and only some are establishable.

        A measured candidate carried the same wrapped offset to a local terminator write
        and to a transfer forwarded through an indirect callback. One run established the
        terminator write; another followed the callback, hit an unresolvable target, and
        reported the numeric defect instead.
        """
        body = _skill_bodies()["bounds-capacity-guard"]

        assert "Enumerate every access that value reaches before choosing" in body
        assert "the writes the changed function performs itself" in body
        assert "not only the ones it passes to a callee" in body
        assert "an unresolved indirect call" in body
        assert "another access on the same value would have established" in body

    def test_the_violated_invariant_decides_which_of_the_two_applies(self):
        """A wrong value that leaves the extent violates the extent, not the domain.

        One semantic change backs one finding, so framing the claim numerically reports
        the mechanism and leaves the violated invariant unreported. A measured candidate
        established a wrapped offset writing outside a reallocated buffer and reported
        the wraparound.
        """
        bodies = _skill_bodies()

        arithmetic = bodies["arithmetic-domain-consumer"]
        assert "the violated invariant is the extent" in arithmetic
        assert "a step in its causal chain rather than a second hypothesis" in arithmetic
        assert "leave the violated invariant unreported" in arithmetic

        bounds = bodies["bounds-capacity-guard"]
        assert "this procedure still owns the hypothesis" in bounds
        assert "only while the access stays inside the object" in bounds


class TestAddedFamilyObligations:
    """The eight families added after the first six, and the boundaries between them.

    Each exists because it has a causal topology the earlier six cannot express — not
    because it maps to a CWE. Where two families can hold one chain, both name the
    boundary, since the analyst may load only one of them.
    """

    def test_return_contract_is_established_not_assumed_from_a_type(self):
        body = _skill_bodies()["return-status-nullability-contract"]

        assert "Establish the producer's return contract from its body" in body
        assert "not infer a contract from a pointer return type alone" in body
        # A caller that checks is the checked shape, not proof another must check.
        assert "that caller is the checked shape" in body
        assert "leaves the contract unresolved rather than presumed nullable" in body

    def test_release_accounting_enumerates_paths_including_error_paths(self):
        body = _skill_bodies()["resource-release-accounting"]

        assert "including error paths and early returns" in body
        # The three ways accounting goes wrong, kept distinct.
        assert "no release once the ownership obligation ends" in body
        assert "more than one release of the same instance" in body
        assert "already transferred responsibility away" in body
        # An error path with no visible release is not a leak on its own.
        assert "responsibility may sit with a caller the evidence does not show" in body

    def test_synchronization_requires_two_contexts_and_a_real_conflict(self):
        body = _skill_bodies()["synchronization-shared-state"]

        assert "One context the evidence can show is not a concurrency claim" in body
        assert "Two reads do not conflict" in body
        # An effect, not "a race" in the abstract.
        assert "rather than asserting a race in the abstract" in body
        assert "not merely somewhere nearby" in body

    def test_check_use_requires_one_identity_and_a_named_changing_agent(self):
        body = _skill_bodies()["check-use-resource-stability"]

        assert "a second derivation does not by itself establish the same resource identity" in body
        assert "A check of one property does not stabilise another" in body
        assert "name what changes" in body
        assert "not infer this shape from a check and a use merely appearing in sequence" in body

    def test_authenticity_binds_the_verified_object_to_the_consumed_one(self):
        body = _skill_bodies()["authenticity-integrity-binding"]

        assert "value-preserving data-flow relation" in body
        assert "a buffer written after verification, is not the verified content" in body
        # A hash nobody compares is not a verification.
        assert "whose result no evidence compares against anything" in body
        assert "may establish content integrity" in body
        assert "does not by itself establish authenticity or origin" in body

    def test_consumption_limit_requires_an_established_range_and_no_release(self):
        body = _skill_bodies()["resource-consumption-limit"]

        assert "A value merely originating outside the function is not an established" in body
        assert "not merely outside the changed region" in body
        assert "release inside the repetition cannot be ruled out" in body
        assert "not infer this family from a loop's presence" in body

    def test_resource_sphere_requires_the_intended_sphere_to_be_evidenced(self):
        body = _skill_bodies()["resource-identity-control-sphere"]

        assert "an intended sphere the evidence does not pin is not a boundary" in body
        # Validating one form and resolving another is the same defect as no validation.
        assert "unless their equivalence and identity binding are established" in body
        assert "not infer this family from a composition of two strings" in body

    def test_parser_consistency_is_about_a_relation_between_fields(self):
        body = _skill_bodies()["parser-structural-consistency"]

        assert "relation the claim says must hold between fields" in body
        assert "A format the evidence does not pin has no relation to violate" in body
        assert "A structural inconsistency is a distinct causal primitive" in body

    def test_every_overlapping_pair_names_the_boundary_from_both_sides(self):
        """A skill is loaded alone, so a one-sided boundary is invisible half the time."""
        bodies = _skill_bodies()
        pairs = [
            ("arithmetic-domain-consumer", "bounds-capacity-guard"),
            ("object-lifetime-reclamation", "resource-release-accounting"),
            ("initialization-reuse-reset", "return-status-nullability-contract"),
            ("authorization-state-precondition", "synchronization-shared-state"),
            ("authorization-state-precondition", "check-use-resource-stability"),
            ("synchronization-shared-state", "check-use-resource-stability"),
            ("bounds-capacity-guard", "resource-consumption-limit"),
            ("bounds-capacity-guard", "parser-structural-consistency"),
            ("authenticity-integrity-binding", "resource-identity-control-sphere"),
            ("object-lifetime-reclamation", "managed-reachability-root"),
        ]
        for left, right in pairs:
            assert right in bodies[left], f"{left} does not name {right}"
            assert left in bodies[right], f"{right} does not name {left}"

    def test_added_skills_keep_the_shared_contract(self):
        added = [
            "authenticity-integrity-binding",
            "check-use-resource-stability",
            "parser-structural-consistency",
            "resource-consumption-limit",
            "resource-identity-control-sphere",
            "resource-release-accounting",
            "return-status-nullability-contract",
            "synchronization-shared-state",
        ]
        bodies = _skill_bodies()
        for name in added:
            assert "Do not assign a classification." in bodies[name], name
            assert "unresolved" in bodies[name], name
            assert "CWE" not in bodies[name], name
            assert "establish every proof obligation separately" in bodies[name], name

    def test_managed_reachability_root_needs_no_release_operation(self):
        """The family exists because a collector runs where no release is visible.

        Requiring one is what locked the family: reclamation driven from a runtime
        reached through an intervening call shows no release at the changed site, so an
        obligation naming one can never be discharged.
        """
        body = _skill_bodies()["managed-reachability-root"]

        assert "a release this procedure never requires" in body
        for obligation in ("registry", "span", "reclamation"):
            assert obligation in body, obligation

    def test_managed_reachability_root_forbids_reasoning_from_the_change_itself(self):
        """Otherwise "after adds a record, so before was broken" discharges everything.

        The record is the most visible part of the change, and a bookkeeping,
        ordering, or iteration record looks identical to a reachability one.
        """
        body = _skill_bodies()["managed-reachability-root"]

        assert "paired add and remove alone" in body
        assert "is correcting a defect" in body
        assert "unrelated to reclamation" in body
        assert "establish the registry's role from its own representation" in body

    def test_managed_reachability_root_requires_both_sides_to_hold_the_value(self):
        """A side that never holds the value is not a side missing the record."""
        body = _skill_bodies()["managed-reachability-root"]

        assert "not a side missing the record" in body

    def test_managed_reachability_root_is_not_displaced_by_registry_capacity(self):
        body = _skill_bodies()["managed-reachability-root"]

        assert "may itself require bounded backing storage" in body
        assert "cursor, an end/capacity value, or a growth routine" in body
        assert "before treating the change as a bounds-only guard" in body
        assert "does not establish that the registry is scanned" in body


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
            SimpleNamespace(hypothesis_label="H1", cwe_id="CWE-664"),
        ],
        cwe_adjudications=[SimpleNamespace(hypothesis_label="H1")],
    )
    reportable = SimpleNamespace(
        findings=[
            SimpleNamespace(hypothesis_label="H1", cwe_id="CWE-416"),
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
            findings=[SimpleNamespace(hypothesis_label="H1", cwe_id="CWE-119")],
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
            findings=[SimpleNamespace(hypothesis_label="H1", cwe_id="CWE-1288")],
            cwe_adjudications=[SimpleNamespace(hypothesis_label="H1", selected_cwe_id="CWE-1288")],
        ),
    )

    accepted, feedback = guardrail(output)
    assert accepted is False
    assert "H2" in feedback
    assert "CWE-787" in feedback
    assert "insufficient_evidence" in feedback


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
            findings=[SimpleNamespace(hypothesis_label="H1", cwe_id="CWE-787")],
            cwe_adjudications=[SimpleNamespace(hypothesis_label="H1", selected_cwe_id="CWE-787")],
        ),
    )

    accepted, _ = guardrail(output)
    assert accepted is True


def test_a_non_selected_adjudication_answers_a_classifiable_hypothesis():
    """An evidence gap is explicit and does not require inventing a finding."""
    from vdentify.agents.crew import _classification_label_check

    check = _classification_label_check({"H1": "digest-a"}, {"H1": ("CWE-787",)})
    typed = SimpleNamespace(
        findings=[],
        cwe_adjudications=[
            SimpleNamespace(
                hypothesis_label="H1",
                decision="insufficient_evidence",
                selected_cwe_id=None,
            ),
        ],
    )

    assert check(typed) == ""


def test_reintroducing_a_refuted_hypothesis_is_caught_by_the_guardrail():
    """The round-level check runs after the round is already paid for.

    Reintroducing a refuted claim fails the round downstream, so on the last round
    the candidate ends in agent_error and an assessment built over every earlier
    round is discarded. Two of ten measured attempts were lost that way. Caught in
    the guardrail it costs one retry that names the claim.
    """
    from vdentify.agents.crew import (
        _investigation_label_check,
        _typed_output_guardrail,
    )

    guardrail = _typed_output_guardrail(
        "CandidateInvestigation",
        _investigation_label_check({"H1": "digest-a"}, {}, {"H1": "digest-a"}),
    )
    output = SimpleNamespace(
        pydantic=SimpleNamespace(
            weakness_hypotheses=[
                SimpleNamespace(hypothesis_id="digest-a", refines="", change_labels=[]),
            ],
            hypothesis_refutations=[],
        ),
    )

    accepted, feedback = guardrail(output)
    assert accepted is False
    assert "H1" in feedback
    assert "refines" in feedback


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
    line recorded ``tools=[]``, and a candidate's whole evidence frontier cost it a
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


def test_structured_finalization_tool_returns_the_typed_answer_directly():
    from vdentify.agents.crew import _structured_finalization_tool
    from vdentify.schemas.models import CandidateInvestigation

    tool = _structured_finalization_tool(CandidateInvestigation)
    raw = tool.run(conclusion="rejected", conclusion_reason="No weakness is established.")

    result = CandidateInvestigation.model_validate_json(raw)
    assert result.conclusion == "rejected"
    assert tool.result_as_answer is True
    assert tool.max_usage_count == 1
    assert "use available tools to answer every missing item" in tool.description


def test_open_obligations_are_named_in_the_prompt(monkeypatch):
    """A retry is a correction only if it is told what its last answer failed on.

    The pipeline cannot make the call that would settle a claim, so what it can do is
    state the claim, the subject, and the tool. That has to reach the prompt.
    """
    from vdentify.agents.crew import create_candidate_investigation_crew

    _stub_agent_construction(monkeypatch)
    obligation = (
        "The source/sink claim on copy_field has no value-flow result for "
        "0x1010 -> 0x1018. Call check_local_microcode_def_use on the before side "
        "for that exact pair, or record the unproven step in the hypothesis' "
        "missing edges."
    )

    _crew, task = create_candidate_investigation_crew(
        _plain_candidate(),
        [],
        (obligation,),
    )

    assert "Proof obligations the previous round left open" in task.description
    assert "check_local_microcode_def_use" in task.description
    assert "0x1010 -> 0x1018" in task.description


def test_a_round_with_nothing_outstanding_says_so(monkeypatch):
    from vdentify.agents.crew import create_candidate_investigation_crew

    _stub_agent_construction(monkeypatch)

    _crew, task = create_candidate_investigation_crew(_plain_candidate(), [], ())

    assert "Proof obligations the previous round left open:\n[]" in task.description


def test_the_previous_round_evidence_reaches_a_retry_in_full(monkeypatch):
    """Each round is a fresh kickoff, so nothing the last one read is still in context.

    Older records are compacted to content-addressed manifests, because the round that
    read them wrote its conclusions into its hypotheses and replaying them cost more
    each round than they added — one measured candidate carried forty-two records and
    roughly half a million characters into a 200k-token prompt. What the *previous*
    round read is different: it reaches the retry only through this prompt.
    """
    from vdentify.agents.crew import create_candidate_investigation_crew
    from vdentify.schemas.models import FunctionEvidencePair, ToolEvidence

    older = ToolEvidence(
        tool_name="get_pseudocode",
        arguments={"role": "before", "function_name_or_address": "sub_OLD"},
        payload={"status": "success", "code": "OLDER_ROUND_BODY"},
    )
    fresh = ToolEvidence(
        tool_name="get_pseudocode",
        arguments={"role": "before", "function_name_or_address": "sub_NEW"},
        payload={"status": "success", "code": "PREVIOUS_ROUND_BODY"},
    )
    candidate = FunctionEvidencePair(
        candidate_id="candidate-1",
        similarity=0.8,
        confidence=0.9,
        targeted_evidence=[older, fresh],
    )

    _stub_agent_construction(monkeypatch)
    _crew, task = create_candidate_investigation_crew(
        candidate,
        [],
        (),
        (),
        (),
        frozenset({fresh.evidence_id}),
    )

    assert "PREVIOUS_ROUND_BODY" in task.description
    assert "OLDER_ROUND_BODY" not in task.description
    # The compacted record is still auditable: its digest stands in for the payload.
    assert "content_digest" in task.description
