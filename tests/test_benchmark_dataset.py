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


def _challenge(*, vulnerabilities=(), challenge_type="delta") -> ChallengeMetadata:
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
        harnesses=("fuzz",),
        vulnerabilities=tuple(vulnerabilities),
        metadata_sha256=digest_bytes(b"metadata"),
    )


def test_case_identity_is_data_driven_and_stable() -> None:
    assert stable_id("repo", "commit", "harness") == stable_id(
        "repo", "commit", "harness",
    )
    assert stable_id("repo", "commit", "harness") != stable_id(
        "repo", "commit", "other",
    )


def test_delta_without_vulnerabilities_is_excluded(tmp_path: Path) -> None:
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    cases, excluded = _cases_for_challenge(workspace, _challenge())
    assert not cases
    assert len(excluded) == 1
    assert excluded[0].reason == "no_vulnerability_patch"


def test_full_without_vulnerabilities_is_excluded(tmp_path: Path) -> None:
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    cases, excluded = _cases_for_challenge(
        workspace, _challenge(challenge_type="full"),
    )
    assert not cases
    assert excluded[0].reason == "no_vulnerability_patch"


def test_cpp_vulnerability_is_included(tmp_path: Path) -> None:
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    vulnerability = VulnerabilityMetadata(
        vulnerability_id="example-001",
        harness="fuzz",
        locations=(
            SourceLocation(path="src/parser.cpp", start_line=10, end_line=12),
        ),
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
        "--- a/src/parser.cpp\n"
        "+++ b/src/parser.cpp\n"
        "@@ -10 +10 @@\n"
        "-old\n"
        "+new\n",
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

    assert _patch_path(
        Client(),
        repository="afc-example",
        branch="challenges/example",
        prefix=".aixcc/vulns/example",
        patch_name="good_patch.diff",
    ) == ".aixcc/vulns/example/patches/good_patch.diff"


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


def test_excluded_projects_never_reach_a_stage(tmp_path: Path) -> None:
    """Filtering in load_cases covers evaluate and report, which read it directly.

    An excluded project left in the set would be scored as a case that never
    completed, which reads as a failure rather than an absence.
    """
    workspace = BenchmarkWorkspace(tmp_path)
    workspace.ensure()
    write_jsonl(
        workspace.cases_path,
        [_benchmark_case("curl"), _benchmark_case(next(iter(EXCLUDED_PROJECTS)))],
    )

    assert [case.project for case in load_cases(workspace)] == ["curl"]
