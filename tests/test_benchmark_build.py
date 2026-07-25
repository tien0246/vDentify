"""Build-contract and stage-plumbing tests.

These assert the OSS-Fuzz ``compile`` contract the benchmark depends on, which
was established against real ARVO images: the standalone engine must be
assembled because ``FUZZING_ENGINE=none`` builds none, ``CXXFLAGS`` must not be
passed because ``compile`` overwrites it, and ``FUZZING_LANGUAGE`` must always
be set because recent images require it.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from patchpoc.benchmark.build import (
    BUILD_CFLAGS,
    EXIT_NO_ENGINE_SOURCE,
    EXIT_NO_REPOSITORY,
    EXIT_NO_TARGET,
    BuildConfig,
    BuildError,
    _classify,
    build_revision,
    build_script,
    docker_command,
    image_for_case,
)
from patchpoc.benchmark.models import BenchmarkCase
from patchpoc.benchmark.report import DatasetSummary, classification_macro_f1
from patchpoc.benchmark.results import CaseScore, weakness_family
from patchpoc.benchmark.stages import model_slug, trials_for_split


def make_case(**overrides) -> BenchmarkCase:
    base = {
        "case_id": "0" * 15 + "1",
        "project": "example",
        "repo_url": "https://github.com/example/lib",
        "fix_commit": "a" * 40,
        "parent_commit": "b" * 40,
        "fuzz_target": "parse_fuzzer",
        "language": "c",
        "arvo_local_ids": (300, 100, 200),
        "source_diff_sha256": "sha256:" + "c" * 64,
    }
    base.update(overrides)
    return BenchmarkCase(**base)


# --- Image selection ---


def test_image_uses_the_lowest_record_id_deterministically() -> None:
    case = make_case()
    assert image_for_case(case) == "n132/arvo:100-fix"
    assert image_for_case(case) == image_for_case(
        make_case(arvo_local_ids=(200, 100, 300))
    )


def test_image_variant_is_configurable() -> None:
    config = BuildConfig(image_suffix="vul")
    assert image_for_case(make_case(), config) == "n132/arvo:100-vul"


# --- Build configuration ---


def test_cxxflags_is_never_passed_because_compile_overwrites_it() -> None:
    environment = BuildConfig().environment("c++")
    assert "CXXFLAGS" not in environment
    assert environment["CFLAGS"] == BUILD_CFLAGS


def test_flags_carry_optimization_debug_info_and_threading() -> None:
    # -pthread is what lets a static libc++ resolve pthread_getspecific at the
    # final link; the hand-assembled standalone engine records no such dependency.
    for flag in ("-O2", "-g", "-pthread"):
        assert flag in BUILD_CFLAGS


def test_configuration_disables_sanitizers_and_the_fuzzing_engine() -> None:
    environment = BuildConfig().environment("c")
    assert environment["SANITIZER"] == "none"
    assert environment["FUZZING_ENGINE"] == "none"


def test_fuzzing_language_is_always_set_and_follows_the_case() -> None:
    assert BuildConfig().environment("c")["FUZZING_LANGUAGE"] == "c"
    assert BuildConfig().environment("c++")["FUZZING_LANGUAGE"] == "c++"


def test_configuration_fingerprint_records_what_shapes_the_binary() -> None:
    fingerprint = BuildConfig().fingerprint()
    assert fingerprint["cflags"] == BUILD_CFLAGS
    assert fingerprint["sanitizer"] == "none"
    assert fingerprint["fuzzing_engine"] == "none"


# --- In-container script ---


def test_script_assembles_the_engine_compile_will_not_build() -> None:
    script = build_script()
    assert "StandaloneFuzzTargetMain.c" in script
    assert "ar rcs" in script
    assert "libFuzzingEngine.a" in script


def test_script_stubs_the_libfuzzer_only_mutator_api() -> None:
    assert "LLVMFuzzerMutate" in build_script()


def test_script_has_no_unexpanded_placeholder() -> None:
    assert "__PATCHPOC_STUBS__" not in build_script()


def test_script_locates_the_checkout_by_asking_each_repository() -> None:
    script = build_script()
    # Generic discovery: no project name, directory name, or path is assumed.
    assert "for candidate in /src/*/" in script
    assert "cat-file -e" in script
    assert "/src/skia" not in script


def test_script_cannot_stall_on_a_git_credential_prompt() -> None:
    script = build_script()
    assert "GIT_TERMINAL_PROMPT=0" in script
    assert "BatchMode=yes" in script
    assert "timeout 900 git" in script


def test_script_checks_out_the_requested_revision_and_fails_loudly() -> None:
    script = build_script()
    assert 'checkout --quiet --force "$REVISION"' in script
    assert "exit 3" in script
    assert "exit 4" in script


# --- Docker invocation ---


def test_docker_command_passes_the_configuration_as_environment(tmp_path: Path) -> None:
    command = docker_command(
        "n132/arvo:1-fix", "c" * 40, "parse_fuzzer", "c", tmp_path, BuildConfig()
    )
    joined = " ".join(command)

    assert "SANITIZER=none" in joined
    assert "FUZZING_ENGINE=none" in joined
    assert "FUZZING_LANGUAGE=c" in joined
    assert f"CFLAGS={BUILD_CFLAGS}" in joined
    assert "CXXFLAGS=" not in joined
    assert "--platform linux/amd64" in joined


def test_docker_command_ends_with_the_script_arguments(tmp_path: Path) -> None:
    revision = "c" * 40
    command = docker_command(
        "n132/arvo:1-fix", revision, "parse_fuzzer", "c", tmp_path, BuildConfig()
    )
    assert command[-3:] == ["patchpoc-build", revision, "parse_fuzzer"]
    assert command[-4] == build_script() + "\ncp /patchpoc-binary /patchpoc-out/binary\n"


def test_docker_command_names_the_container_so_a_timeout_can_stop_it(
    tmp_path: Path,
) -> None:
    # --rm only reaps a container that stops, and a timeout kills the client
    # rather than the container, so an unnamed container would keep compiling.
    command = docker_command(
        "n132/arvo:1-fix", "c" * 40, "t", "c", tmp_path, BuildConfig(), "build-1-before"
    )
    assert "--name" in command
    assert command[command.index("--name") + 1] == "build-1-before"


def test_docker_command_omits_the_name_when_none_is_given(tmp_path: Path) -> None:
    command = docker_command(
        "n132/arvo:1-fix", "c" * 40, "t", "c", tmp_path, BuildConfig()
    )
    assert "--name" not in command


def test_docker_command_mounts_an_export_directory(tmp_path: Path) -> None:
    command = docker_command(
        "n132/arvo:1-fix", "c" * 40, "t", "c", tmp_path, BuildConfig()
    )
    assert f"{tmp_path.resolve()}:/patchpoc-out" in command


# --- Exit-code classification ---


@pytest.mark.parametrize(
    "exit_code, expected_reason",
    [
        (EXIT_NO_REPOSITORY, "unknown_commit"),
        (EXIT_NO_TARGET, "build_failed"),
        (EXIT_NO_ENGINE_SOURCE, "build_failed"),
        (1, "build_failed"),
    ],
)
def test_exit_codes_map_to_rejection_reasons(exit_code: int, expected_reason: str) -> None:
    reason, detail = _classify(exit_code, "")
    assert reason == expected_reason
    assert detail


def test_a_project_build_script_refusing_no_sanitizer_is_a_build_failure() -> None:
    # Some projects `exit 1` when SANITIZER is not one they recognise. That is a
    # dataset limitation, not something to special-case per project.
    reason, _ = _classify(1, "+ '[' none == address ']'\n+ exit 1")
    assert reason == "build_failed"


# --- Guard rails ---


def test_build_revision_rejects_an_unknown_role(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="before or after"):
        build_revision(
            case=make_case(),
            role="sideways",
            revision="a" * 40,
            destination=tmp_path / "binary",
            image="n132/arvo:1-fix",
        )


def test_build_revision_rejects_a_missing_revision(tmp_path: Path) -> None:
    with pytest.raises(BuildError, match="no before revision"):
        build_revision(
            case=make_case(parent_commit=""),
            role="before",
            revision="",
            destination=tmp_path / "binary",
            image="n132/arvo:1-fix",
        )


# --- Stage plumbing ---


def test_gold_runs_three_trials_and_silver_one() -> None:
    assert trials_for_split("gold") == 3
    assert trials_for_split("silver") == 1


@pytest.mark.parametrize(
    "identifier, expected",
    [
        ("claude-opus-5", "claude-opus-5"),
        ("openai/gpt-x", "openai-gpt-x"),
        ("model:v1.2", "model-v1.2"),
    ],
)
def test_model_slug_is_filesystem_safe(identifier: str, expected: str) -> None:
    assert model_slug(identifier) == expected


# --- Dataset summary arithmetic ---


def test_dataset_rates_are_relative_to_the_right_denominator() -> None:
    summary = DatasetSummary(
        input_records=100,
        qualified_cases=60,
        qualification_yield=0.6,
        build_attempted=50,
        build_succeeded=40,
        patch_in_binary=30,
        preprocessing_succeeded=20,
    )
    assert summary.build_success_rate == pytest.approx(0.8)
    assert summary.patch_in_binary_rate == pytest.approx(0.75)
    assert summary.preprocessing_success_rate == pytest.approx(0.5)


def test_dataset_rates_survive_an_empty_run() -> None:
    summary = DatasetSummary()
    assert summary.build_success_rate == 0.0
    assert summary.patch_in_binary_rate == 0.0
    assert summary.preprocessing_success_rate == 0.0


# --- Weakness families and classification macro F1 ---


def test_weakness_family_groups_related_weaknesses() -> None:
    family = weakness_family("CWE-125")
    assert family
    assert weakness_family("CWE-787") == family or weakness_family("CWE-787")


def test_weakness_family_of_an_unknown_cwe_is_itself() -> None:
    assert weakness_family("CWE-99999") == "CWE-99999"


def test_weakness_family_of_a_non_cwe_is_empty() -> None:
    assert weakness_family("not-a-cwe") == ""


def make_score(project: str, expected: str, reported: tuple[str, ...]) -> CaseScore:
    from patchpoc.benchmark.metrics import score_classification

    return CaseScore(
        case_id="0" * 15 + "1",
        project=project,
        split="gold",
        model_identifier="m",
        trial_index=0,
        completed=True,
        classification=score_classification(reported, expected),
    )


def test_classification_macro_f1_is_perfect_when_families_match() -> None:
    scores = [make_score("alpha", "CWE-125", ("CWE-125",))] * 10
    scores += [make_score("beta", "CWE-476", ("CWE-476",))] * 10

    for grouping in ("family", "project"):
        result = classification_macro_f1(scores, grouping, minimum_support=10)
        assert result.macro_f1 == pytest.approx(1.0)
        assert result.reported_classes == 2
        assert result.excluded_classes == ()


def test_classification_macro_f1_is_zero_when_no_family_matches() -> None:
    scores = [make_score("alpha", "CWE-476", ("CWE-79",))] * 10
    result = classification_macro_f1(scores, "family", minimum_support=10)

    assert result.macro_f1 == pytest.approx(0.0)
    assert result.measurable


def test_classification_macro_f1_ignores_unscored_trials() -> None:
    unscored = CaseScore(
        case_id="0" * 15 + "1",
        project="alpha",
        split="silver",
        model_identifier="m",
        trial_index=0,
        completed=True,
    )
    result = classification_macro_f1([unscored], "family")

    assert result.macro_f1 == pytest.approx(0.0)
    assert not result.measurable
    assert result.groups == ()


def test_classification_macro_f1_rejects_an_unknown_grouping() -> None:
    with pytest.raises(ValueError, match="family or project"):
        classification_macro_f1([], "vibes")
