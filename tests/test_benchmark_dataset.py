from pathlib import Path

from vdentify.benchmark.dataset import (
    EXCLUDED_PROJECTS,
    _cases_for_challenge,
    _patch_path,
    _repository_names,
    digest_bytes,
    load_cases,
    stable_id,
    write_jsonl,
)
from vdentify.benchmark.models import (
    BenchmarkCase,
    ChallengeMetadata,
    SourceLocation,
    VulnerabilityMetadata,
)
from vdentify.benchmark.workspace import BenchmarkWorkspace


def _challenge(
    *,
    vulnerabilities=(),
    challenge_type="delta",
    harnesses=("fuzz",),
) -> ChallengeMetadata:
    return ChallengeMetadata(
        challenge_id="a" * 16,
        repository="afc-example",
        repository_url="https://github.com/AIxCyberChallenge/afc-example.git",
        branch="challenges/ex-delta-01",
        commit="b" * 40,
        name="example",
        project="example",
        challenge_type=challenge_type,
        base_ref="c" * 40,
        fuzz_tooling_url="https://github.com/aixcc-finals/oss-fuzz-aixcc.git",
        fuzz_tooling_ref="challenge-state/ex-delta-01",
        harnesses=harnesses,
        vulnerabilities=tuple(vulnerabilities),
        metadata_sha256=digest_bytes(b"metadata"),
    )


def test_case_identity_is_data_driven_and_stable() -> None:
    assert stable_id("repo", "commit", "harness") == stable_id(
        "repo",
        "commit",
        "harness",
    )
    assert stable_id("repo", "commit", "harness") != stable_id(
        "repo",
        "commit",
        "other",
    )


def test_a_challenge_without_vulnerabilities_becomes_the_negative_control(
    tmp_path: Path,
) -> None:
    """The dataset needs a case whose right answer is "no finding"."""
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    cases, excluded = _cases_for_challenge(workspace, _challenge())
    assert not excluded
    assert len(cases) == 1
    case = cases[0]
    assert case.kind == "negative"
    assert case.harness == "fuzz"
    assert case.base_ref == "c" * 40
    assert case.challenge_commit == "b" * 40
    # Nothing describes a vulnerability, because there is none to describe.
    assert case.vulnerability_id == ""
    assert case.expected_cwes == ()
    assert case.locations == ()
    assert case.patch_file == ""


def test_a_full_challenge_has_no_prior_state_to_pair_against(
    tmp_path: Path,
) -> None:
    """Its base_ref names its own branch, so both sides would be one tree."""
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    cases, excluded = _cases_for_challenge(
        workspace,
        _challenge(challenge_type="full"),
    )
    assert not cases
    assert excluded[0].reason == "no_negative_pair"
    assert "no prior state" in excluded[0].detail


def test_a_challenge_with_no_harness_cannot_be_built(tmp_path: Path) -> None:
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    cases, excluded = _cases_for_challenge(workspace, _challenge(harnesses=()))

    assert not cases
    assert excluded[0].reason == "no_negative_pair"
    assert "no harness" in excluded[0].detail


def test_cpp_vulnerability_is_included(tmp_path: Path) -> None:
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    vulnerability = VulnerabilityMetadata(
        vulnerability_id="example-001",
        harness="fuzz",
        locations=(SourceLocation(path="src/parser.cpp", start_line=10, end_line=12),),
        good_patch="good_patch.diff",
        patch_sha256=digest_bytes(b"patch"),
    )
    challenge = _challenge(
        vulnerabilities=(vulnerability,),
        challenge_type="delta",
    )
    patch = (
        workspace.dataset_dir
        / "raw"
        / challenge.challenge_id
        / "vulns"
        / vulnerability.vulnerability_id
        / vulnerability.good_patch
    )
    patch.parent.mkdir(parents=True)
    patch.write_text(
        "--- a/src/parser.cpp\n+++ b/src/parser.cpp\n@@ -10 +10 @@\n-old\n+new\n",
        encoding="utf-8",
    )

    cases, excluded = _cases_for_challenge(workspace, challenge)

    assert len(cases) == 1
    assert cases[0].vulnerability_id == vulnerability.vulnerability_id
    assert not excluded


def test_repository_discovery_does_not_trust_github_language() -> None:
    class Client:
        def json(self, url, *, params=None):
            return [
                {"name": "afc-native", "language": "C++"},
                {"name": "afc-mixed", "language": "Shell"},
                {"name": "unrelated", "language": "C"},
            ]

    assert _repository_names(Client()) == ("afc-mixed", "afc-native")


def test_patch_path_resolves_nested_blob_without_case_specific_rules() -> None:
    class Client:
        def json(self, url, *, params=None):
            return {
                "truncated": False,
                "tree": [
                    {
                        "type": "blob",
                        "path": ".aixcc/vulns/example/patches/good_patch.diff",
                    },
                ],
            }

    assert (
        _patch_path(
            Client(),
            repository="afc-example",
            branch="challenges/example",
            prefix=".aixcc/vulns/example",
            patch_name="good_patch.diff",
        )
        == ".aixcc/vulns/example/patches/good_patch.diff"
    )


def _benchmark_case(project: str) -> BenchmarkCase:
    return BenchmarkCase(
        case_id=stable_id(project),
        challenge_id="a" * 16,
        kind="vulnerability",
        project=project,
        challenge_name=project,
        repository_url=f"https://github.com/AIxCyberChallenge/afc-{project}.git",
        challenge_commit="b" * 40,
        harness="fuzz",
        fuzz_tooling_url="https://github.com/aixcc-finals/oss-fuzz-aixcc.git",
        fuzz_tooling_ref="challenge-state/ex-01",
    )


def test_excluded_projects_never_reach_a_stage(tmp_path: Path, monkeypatch) -> None:
    """Filtering in load_cases covers evaluate and report, which read it directly.

    An excluded project left in the set would be scored as a case that never
    completed, which reads as a failure rather than an absence.
    """
    monkeypatch.setenv("VDENTIFY_BENCHMARK_ALL_CASES", "1")
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    write_jsonl(
        workspace.cases_path,
        [_benchmark_case("curl"), _benchmark_case(next(iter(EXCLUDED_PROJECTS)))],
    )

    assert [case.project for case in load_cases(workspace)] == ["curl"]


def test_the_pinned_manifest_is_what_a_stage_reads(tmp_path: Path, monkeypatch) -> None:
    """A synced manifest moves with the build farm; the pinned one does not.

    sync writes cases this pipeline cannot answer -- a build with no binary, a
    pair BinDiff reports no changed function for -- and scoring counts each as a
    miss, so the denominator changes without the analysis changing.
    """
    monkeypatch.delenv("VDENTIFY_BENCHMARK_ALL_CASES", raising=False)
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    write_jsonl(workspace.cases_path, [_benchmark_case("curl")])

    cases = load_cases(workspace)

    assert len(cases) > 1
    assert all(case.project not in EXCLUDED_PROJECTS for case in cases)
    assert {case.kind for case in cases} == {"vulnerability"}


def test_platform_selection_includes_all_linux_and_supported_windows_cases(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.delenv("VDENTIFY_BENCHMARK_ALL_CASES", raising=False)
    workspace = BenchmarkWorkspace(tmp_path)

    linux = load_cases(workspace, platform="linux")
    windows = load_cases(workspace, platform="windows")
    combined = load_cases(workspace, platform="both")

    assert len(linux) == 29
    assert len(windows) == 9
    assert len(combined) == len(linux) + len(windows)
    assert {case.platform for case in linux} == {"linux"}
    assert {case.platform for case in windows} == {"windows"}
    assert {case.source_case_id for case in windows} <= {case.case_id for case in linux}
    assert all(case.case_id != case.source_case_id for case in windows)


def test_a_republished_challenge_contributes_one_case(tmp_path: Path) -> None:
    """A later exhibition round reuses the bug, so scoring must not count it twice."""
    from vdentify.benchmark.dataset import _without_republished_cases

    def case(case_id: str, challenge_id: str, patch: str) -> BenchmarkCase:
        return BenchmarkCase(
            case_id=case_id,
            challenge_id=challenge_id,
            kind="vulnerability",
            project="libxml2",
            challenge_name="Commentastrophe",
            repository_url="https://github.com/AIxCyberChallenge/afc-libxml2.git",
            challenge_commit="b" * 40,
            harness="html",
            fuzz_tooling_url="https://github.com/aixcc-finals/oss-fuzz-aixcc.git",
            fuzz_tooling_ref="challenge-state/lx-delta-01",
            vulnerability_id="vuln_001",
            expected_cwes=("CWE-122",),
            patch_file="dataset/raw/x/vulns/vuln_001/good_patch.diff",
            patch_sha256=patch,
        )

    same = digest_bytes(b"one good patch")
    other = digest_bytes(b"a different patch")
    kept, duplicates = _without_republished_cases(
        [
            case("1" * 16, "a" * 16, same),
            case("2" * 16, "b" * 16, same),
            case("3" * 16, "c" * 16, other),
        ],
        [],
    )

    assert [c.case_id for c in kept] == ["1" * 16, "3" * 16]
    assert len(duplicates) == 1
    assert duplicates[0].reason == "republished_vulnerability"
    assert "1" * 16 in duplicates[0].detail


def test_the_round_a_challenge_was_superseded_in_is_the_copy_dropped(
    tmp_path: Path,
) -> None:
    """An exN branch is the earlier exhibition packaging of the same bug."""
    from vdentify.benchmark.dataset import _without_republished_cases

    def challenge_on(challenge_id: str, branch: str) -> ChallengeMetadata:
        return ChallengeMetadata(
            challenge_id=challenge_id,
            repository="afc-libxml2",
            repository_url="https://github.com/AIxCyberChallenge/afc-libxml2.git",
            branch=branch,
            commit="b" * 40,
            name="Commentastrophe",
            project="libxml2",
            challenge_type="delta",
            base_ref="c" * 40,
            fuzz_tooling_url="https://github.com/aixcc-finals/oss-fuzz-aixcc.git",
            fuzz_tooling_ref="challenge-state/lx-delta-01",
            harnesses=("html",),
            metadata_sha256=digest_bytes(b"metadata"),
        )

    def case(case_id: str, challenge_id: str, patch: str) -> BenchmarkCase:
        return BenchmarkCase(
            case_id=case_id,
            challenge_id=challenge_id,
            kind="vulnerability",
            project="libxml2",
            challenge_name="Commentastrophe",
            repository_url="https://github.com/AIxCyberChallenge/afc-libxml2.git",
            challenge_commit="b" * 40,
            harness="html",
            fuzz_tooling_url="https://github.com/aixcc-finals/oss-fuzz-aixcc.git",
            fuzz_tooling_ref="challenge-state/lx-delta-01",
            vulnerability_id="vuln_001",
            expected_cwes=("CWE-122",),
            patch_file="dataset/raw/x/vulns/vuln_001/good_patch.diff",
            patch_sha256=patch,
        )

    patch = digest_bytes(b"one good patch")
    # The exhibition copy sorts first by case_id, so only the branch can decide.
    kept, duplicates = _without_republished_cases(
        [
            case("1" * 16, "a" * 16, patch),
            case("9" * 16, "b" * 16, patch),
        ],
        [
            challenge_on("a" * 16, "challenges/lx-ex1-delta-01"),
            challenge_on("b" * 16, "challenges/lx-delta-01"),
        ],
    )

    assert [c.case_id for c in kept] == ["9" * 16]
    assert duplicates[0].branch == "challenges/lx-ex1-delta-01"


def test_a_case_without_a_patch_digest_is_never_deduplicated(tmp_path: Path) -> None:
    """Negative cases carry no patch, and they are not copies of one another."""
    from vdentify.benchmark.dataset import _without_republished_cases

    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    first, _ = _cases_for_challenge(workspace, _challenge())
    second, _ = _cases_for_challenge(
        workspace,
        _challenge(harnesses=("other-fuzz",)),
    )

    kept, duplicates = _without_republished_cases([*first, *second], [])

    assert len(kept) == 2
    assert not duplicates
