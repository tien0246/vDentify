"""Workspace isolation and annotation-validation tests.

The benchmark's central integrity claim is that an agent cannot read the answer
it is being scored against. These tests assert the layout enforces that.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from patchpoc.benchmark.oracle import (
    AddressRange,
    BinaryOracle,
    FunctionRange,
    SectionDigest,
    StripVerification,
)
from patchpoc.benchmark.prepare import CaseBuildRecord, CaseOracle, write_case_artifacts
from patchpoc.benchmark.results import GoldAnnotation
from patchpoc.benchmark.stages import StageError, validate_annotations
from patchpoc.benchmark.workspace import BenchmarkWorkspace
from tests.test_benchmark_manifest import make_case

DIGEST = "sha256:" + "0" * 64
CASE_ID = "0123456789abcdef"


def make_binary_oracle(role: str) -> BinaryOracle:
    return BinaryOracle(
        role=role,
        unstripped_sha256=DIGEST,
        text=SectionDigest(name=".text", address=0x1000, size=0x100, sha256=DIGEST),
        functions=(FunctionRange(name="target", start=0x1000, end=0x1100),),
        line_map_size=10,
        compiled_files=("/src/p/target.c",),
        changed_ranges=(AddressRange(start=0x1010, end=0x1020, function="target"),),
        changed_functions=("target",),
    )


def make_strip() -> StripVerification:
    return StripVerification(
        text_unchanged=True,
        symbol_table_removed=True,
        debug_sections_removed=True,
        remaining_sections=(".text", ".dynsym"),
        stripped_sha256=DIGEST,
    )


@pytest.fixture
def workspace(tmp_path: Path) -> BenchmarkWorkspace:
    space = BenchmarkWorkspace(tmp_path / "bench")
    space.ensure()
    return space


def make_oracle() -> CaseOracle:
    return CaseOracle(
        case_id=CASE_ID,
        fuzz_target="parse_fuzzer",
        parent_commit="b" * 40,
        fix_commit="a" * 40,
        source_diff_sha256=DIGEST,
        changed_source_files=("src/target.c",),
        before=make_binary_oracle("before"),
        after=make_binary_oracle("after"),
        strip_before=make_strip(),
        strip_after=make_strip(),
    )


def make_record() -> CaseBuildRecord:
    return CaseBuildRecord(
        case_id=CASE_ID,
        project="example",
        fuzz_target="parse_fuzzer",
        image="n132/arvo:1-fix",
        ok=True,
        affected_functions=("target",),
    )


# --- Layout separation ---


def test_the_three_lifetimes_live_in_separate_trees(workspace: BenchmarkWorkspace) -> None:
    build = workspace.case_build_dir(CASE_ID)
    artifacts = workspace.case_artifacts_dir(CASE_ID)
    trial = workspace.trial_dir("model-x", CASE_ID, 0)

    assert build != artifacts != trial
    assert not str(artifacts).startswith(str(build))
    assert not str(trial).startswith(str(build))
    assert not str(trial).startswith(str(artifacts))


def test_the_oracle_lives_under_builds_only(workspace: BenchmarkWorkspace) -> None:
    oracle_path = workspace.case_oracle_path(CASE_ID)

    assert oracle_path.parent == workspace.case_build_dir(CASE_ID)
    assert str(oracle_path).startswith(str(workspace.builds_dir))
    assert not str(oracle_path).startswith(str(workspace.artifacts_dir))
    assert not str(oracle_path).startswith(str(workspace.trials_dir))


def test_writing_case_artifacts_touches_nothing_an_agent_can_read(
    workspace: BenchmarkWorkspace,
) -> None:
    write_case_artifacts(workspace, make_record(), make_oracle())

    assert workspace.case_oracle_path(CASE_ID).is_file()
    assert workspace.case_build_path(CASE_ID).is_file()

    exposed = list(workspace.artifacts_dir.rglob("*")) + list(
        workspace.trials_dir.rglob("*")
    )
    assert exposed == []


def test_no_oracle_file_appears_in_an_agent_workspace(
    workspace: BenchmarkWorkspace,
) -> None:
    write_case_artifacts(workspace, make_record(), make_oracle())

    artifacts = workspace.case_artifacts_dir(CASE_ID)
    trial = workspace.trial_dir("model-x", CASE_ID, 0)
    artifacts.mkdir(parents=True, exist_ok=True)
    trial.mkdir(parents=True, exist_ok=True)
    (artifacts / "diff.BinDiff").write_text("artifact")
    (trial / "report.json").write_text("{}")

    for root in (artifacts, trial):
        names = {path.name for path in root.rglob("*")}
        assert "oracle.json" not in names


def test_a_case_rejected_after_being_accepted_loses_its_stale_oracle(
    workspace: BenchmarkWorkspace,
) -> None:
    """Later stages treat an oracle's presence as proof the case is usable."""
    write_case_artifacts(workspace, make_record(), make_oracle())
    assert workspace.case_oracle_path(CASE_ID).is_file()

    rejected = CaseBuildRecord(
        case_id=CASE_ID,
        project="example",
        fuzz_target="parse_fuzzer",
        image="n132/arvo:1-fix",
        ok=False,
        reason="sanitizer_instrumented",
        detail="links the address sanitizer runtime",
    )
    write_case_artifacts(workspace, rejected, None)

    assert not workspace.case_oracle_path(CASE_ID).exists()


def test_a_rejected_case_records_no_oracle(workspace: BenchmarkWorkspace) -> None:
    record = CaseBuildRecord(
        case_id=CASE_ID,
        project="example",
        fuzz_target="parse_fuzzer",
        image="n132/arvo:1-fix",
        ok=False,
        reason="patch_not_in_binary",
        detail="no changed line maps into the target",
    )
    write_case_artifacts(workspace, record, None)

    assert workspace.case_build_path(CASE_ID).is_file()
    assert not workspace.case_oracle_path(CASE_ID).exists()


def test_trial_directories_are_separate_per_model_and_trial(
    workspace: BenchmarkWorkspace,
) -> None:
    first = workspace.trial_dir("model-a", CASE_ID, 0)
    second = workspace.trial_dir("model-a", CASE_ID, 1)
    other_model = workspace.trial_dir("model-b", CASE_ID, 0)

    assert len({first, second, other_model}) == 3


def test_case_oracle_reports_affected_functions_from_both_sides() -> None:
    oracle = make_oracle()
    assert oracle.affected_functions == ("target",)


# --- Annotation validation ---


def annotation(**overrides) -> GoldAnnotation:
    base = {
        "case_id": CASE_ID,
        "changed_invariant": "Declared length must not exceed the buffer size.",
        "root_cause": "The length field is trusted without an upper bound check.",
        "affected_functions": ("target",),
        "impact_family": "memory-safety",
        "primary_cwe": "CWE-125",
        "acceptable_ancestors": ("CWE-119",),
        "reviewers": ("reviewer-a", "reviewer-b"),
        "adjudicated_by": "reviewer-c",
    }
    base.update(overrides)
    return GoldAnnotation(**base)


def test_a_well_formed_annotation_validates() -> None:
    case = make_case("example", 1)
    entry = annotation(case_id=case.case_id)
    validate_annotations({case.case_id: entry}, [case])


def test_an_annotation_for_an_unknown_case_is_rejected() -> None:
    with pytest.raises(StageError, match="not a case in this split"):
        validate_annotations({CASE_ID: annotation()}, [make_case("example", 1)])


def test_one_reviewer_signing_off_twice_is_rejected() -> None:
    case = make_case("example", 1)
    entry = annotation(case_id=case.case_id, reviewers=("solo", "solo"))
    with pytest.raises(StageError, match="two distinct reviewers"):
        validate_annotations({case.case_id: entry}, [case])


def test_a_primary_cwe_listed_as_its_own_ancestor_is_rejected() -> None:
    case = make_case("example", 1)
    entry = annotation(
        case_id=case.case_id, primary_cwe="CWE-125", acceptable_ancestors=("CWE-125",)
    )
    with pytest.raises(StageError, match="also listed as an acceptable ancestor"):
        validate_annotations({case.case_id: entry}, [case])


def test_no_annotations_validates_trivially() -> None:
    validate_annotations({}, [make_case("example", 1)])


def test_an_annotation_needs_two_reviewers_at_the_model_level() -> None:
    with pytest.raises(ValueError):
        annotation(reviewers=("only-one",))


def test_an_annotation_rejects_a_malformed_ancestor_cwe() -> None:
    with pytest.raises(ValueError, match="Not a CWE identifier"):
        annotation(acceptable_ancestors=("not-a-cwe",))
