"""Manifest validation and deterministic split-stability tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from patchpoc.benchmark.manifest import BenchmarkManifest, ManifestError, read_jsonl
from patchpoc.benchmark.models import BenchmarkCase, RejectedRecord
from patchpoc.benchmark.qualify import compute_case_id
from patchpoc.benchmark.selection import DEFAULT_SALT, select_cases, selection_digest


def make_case(project: str, index: int, **overrides) -> BenchmarkCase:
    repo = f"https://github.com/{project}/repo"
    commit = f"{index:040x}"
    target = f"{project}_fuzzer"
    base = {
        "case_id": compute_case_id(repo, commit, target),
        "project": project,
        "repo_url": repo,
        "fix_commit": commit,
        "fuzz_target": target,
        "language": "c",
        "arvo_local_ids": (index,),
    }
    base.update(overrides)
    return BenchmarkCase(**base)


def make_pool(projects: dict[str, int]) -> list[BenchmarkCase]:
    cases: list[BenchmarkCase] = []
    index = 1
    for project, count in projects.items():
        for _ in range(count):
            cases.append(make_case(project, index))
            index += 1
    return cases


# --- Manifest round trip ---


def test_case_manifest_round_trips_unchanged(tmp_path: Path) -> None:
    manifest = BenchmarkManifest(tmp_path)
    cases = make_pool({"alpha": 3, "beta": 2})
    manifest.write_cases(cases)

    loaded = manifest.read_cases()
    assert {case.case_id for case in loaded} == {case.case_id for case in cases}
    assert loaded == tuple(sorted(cases, key=lambda case: case.case_id))


def test_manifest_lines_are_canonical_and_stable(tmp_path: Path) -> None:
    manifest = BenchmarkManifest(tmp_path)
    cases = make_pool({"alpha": 4})
    manifest.write_cases(cases)
    first = manifest.cases_path.read_text(encoding="utf-8")

    manifest.write_cases(reversed(cases))
    assert manifest.cases_path.read_text(encoding="utf-8") == first

    for line in first.splitlines():
        payload = json.loads(line)
        assert list(payload) == sorted(payload)


def test_manifest_rejects_unknown_field(tmp_path: Path) -> None:
    path = tmp_path / "cases.jsonl"
    case = make_case("alpha", 1)
    payload = json.loads(case.model_dump_json())
    payload["surprise"] = True
    path.write_text(json.dumps(payload) + "\n", encoding="utf-8")

    with pytest.raises(ManifestError, match="not a valid BenchmarkCase"):
        list(read_jsonl(path, BenchmarkCase))


def test_manifest_rejects_malformed_case_id(tmp_path: Path) -> None:
    path = tmp_path / "cases.jsonl"
    payload = json.loads(make_case("alpha", 1).model_dump_json())
    payload["case_id"] = "not-a-digest"
    path.write_text(json.dumps(payload) + "\n", encoding="utf-8")

    with pytest.raises(ManifestError):
        list(read_jsonl(path, BenchmarkCase))


def test_manifest_rejects_duplicate_case_ids(tmp_path: Path) -> None:
    manifest = BenchmarkManifest(tmp_path)
    case = make_case("alpha", 1)
    manifest.cases_path.parent.mkdir(parents=True, exist_ok=True)
    line = case.model_dump_json()
    manifest.cases_path.write_text(f"{line}\n{line}\n", encoding="utf-8")

    with pytest.raises(ManifestError, match="Duplicate case_id"):
        manifest.read_cases()


def test_missing_manifest_is_reported(tmp_path: Path) -> None:
    with pytest.raises(ManifestError, match="Manifest not found"):
        list(read_jsonl(tmp_path / "absent.jsonl", BenchmarkCase))


def test_rejected_manifest_round_trips(tmp_path: Path) -> None:
    manifest = BenchmarkManifest(tmp_path)
    rejected = [
        RejectedRecord(
            local_ids=(1, 2),
            project="alpha",
            reason="merge_commit",
            detail="two parents",
        )
    ]
    manifest.write_rejected(rejected)
    assert manifest.read_rejected() == tuple(rejected)


# --- Selection determinism and stability ---


def test_selection_is_deterministic() -> None:
    pool = make_pool({"alpha": 5, "beta": 5, "gamma": 5})
    first = select_cases(pool, gold_size=3, silver_size=6)
    second = select_cases(list(reversed(pool)), gold_size=3, silver_size=6)
    assert first == second


def test_selection_records_the_full_ranking() -> None:
    pool = make_pool({"alpha": 4, "beta": 4})
    result = select_cases(pool, gold_size=2, silver_size=2)

    assert len(result.ranking) == len(pool)
    assert [entry.rank for entry in result.ranking] == list(range(len(pool)))
    assert len(result.case_ids("gold")) == 2
    assert len(result.case_ids("silver")) == 2
    unselected = [entry for entry in result.ranking if entry.split == "unselected"]
    assert len(unselected) == 4


def test_selection_interleaves_projects_before_repeating_one() -> None:
    pool = make_pool({"alpha": 10, "beta": 1, "gamma": 1})
    result = select_cases(pool, gold_size=3, silver_size=0)

    gold_projects = {
        entry.project for entry in result.ranking if entry.split == "gold"
    }
    assert gold_projects == {"alpha", "beta", "gamma"}


def test_first_round_covers_every_project_exactly_once() -> None:
    pool = make_pool({"alpha": 6, "beta": 3, "gamma": 2})
    result = select_cases(pool, gold_size=0, silver_size=0)

    first_round = [entry for entry in result.ranking if entry.project_round == 0]
    assert [entry.project for entry in first_round] == sorted(
        {"alpha", "beta", "gamma"},
        key=lambda project: min(
            selection_digest(DEFAULT_SALT, entry.case_id)
            for entry in result.ranking
            if entry.project == project
        ),
    )


def test_growing_the_pool_keeps_pinned_splits() -> None:
    pool = make_pool({"alpha": 4, "beta": 4})
    baseline = select_cases(pool, gold_size=3, silver_size=3)
    pinned = {
        entry.case_id: entry.split
        for entry in baseline.ranking
        if entry.split in ("gold", "silver")
    }

    grown = pool + make_pool({"delta": 5, "epsilon": 5})
    result = select_cases(grown, gold_size=3, silver_size=3, pinned_splits=pinned)

    for case_id, split in pinned.items():
        assert result.split_of(case_id) == split
    assert len(result.case_ids("gold")) == 3
    assert len(result.case_ids("silver")) == 3
    assert all(
        entry.pinned for entry in result.ranking if entry.case_id in pinned
    )


def test_pinning_more_than_the_split_allows_is_an_error() -> None:
    pool = make_pool({"alpha": 4})
    baseline = select_cases(pool, gold_size=4, silver_size=0)
    pinned = {entry.case_id: "gold" for entry in baseline.ranking}

    with pytest.raises(ValueError, match="More cases pinned to gold"):
        select_cases(pool, gold_size=2, silver_size=0, pinned_splits=pinned)


def test_pinned_case_absent_from_pool_is_ignored() -> None:
    pool = make_pool({"alpha": 3})
    result = select_cases(
        pool, gold_size=1, silver_size=0, pinned_splits={"0" * 16: "gold"}
    )
    assert len(result.case_ids("gold")) == 1


def test_selection_salt_changes_the_ranking() -> None:
    pool = make_pool({"alpha": 6, "beta": 6})
    default = select_cases(pool, gold_size=4, silver_size=0)
    salted = select_cases(pool, salt="other-salt", gold_size=4, silver_size=0)
    assert set(default.case_ids("gold")) != set(salted.case_ids("gold"))


def test_selection_round_trips_through_the_manifest(tmp_path: Path) -> None:
    manifest = BenchmarkManifest(tmp_path)
    result = select_cases(make_pool({"alpha": 3, "beta": 3}), gold_size=2, silver_size=2)
    manifest.write_selection(result)
    assert manifest.read_selection() == result


def test_split_of_rejects_unknown_case() -> None:
    result = select_cases(make_pool({"alpha": 2}), gold_size=1, silver_size=1)
    with pytest.raises(KeyError):
        result.split_of("f" * 16)
