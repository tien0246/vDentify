"""Importer, deduplication, and qualification regression tests."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from patchpoc.benchmark.arvo import (
    ARVO_RELEASES,
    ArvoSyncError,
    DEFAULT_ARVO_RELEASE,
    get_release,
    load_records,
    verify_database,
)
from patchpoc.benchmark.models import ArvoRecord
from patchpoc.benchmark.qualify import (
    compute_case_id,
    normalize_repo_url,
    qualify_records,
)

RELEASE = ARVO_RELEASES[DEFAULT_ARVO_RELEASE]


def make_record(**overrides) -> ArvoRecord:
    base = {
        "local_id": 1,
        "project": "example",
        "repo_addr": "https://github.com/example/lib.git",
        "fix_commit": "a" * 40,
        "fuzz_target": "parse_fuzzer",
        "fuzz_engine": "libfuzzer",
        "sanitizer": "asan",
        "crash_type": "Heap-buffer-overflow READ 4",
        "severity": "High",
        "language": "c",
        "submodule_bug": False,
        "report": "",
        "patch_url": "",
    }
    base.update(overrides)
    return ArvoRecord(**base)


def qualify(records) -> object:
    return qualify_records(
        records, release_tag=RELEASE.tag, db_sha256=RELEASE.db_sha256
    )


# --- Repository normalization ---


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("https://github.com/Example/Lib.git", "https://github.com/Example/Lib"),
        ("https://github.com/Example/Lib/", "https://github.com/Example/Lib"),
        ("HTTPS://GitHub.com/Example/Lib", "https://github.com/Example/Lib"),
        ("git://github.com/Example/Lib.git", "https://github.com/Example/Lib"),
        ("https://github.com:443/Example/Lib", "https://github.com/Example/Lib"),
        ("https://git.ffmpeg.org/ffmpeg.git", "https://git.ffmpeg.org/ffmpeg"),
        ("", ""),
    ],
)
def test_normalize_repo_url_canonicalizes_mirrors(raw: str, expected: str) -> None:
    assert normalize_repo_url(raw) == expected


def test_normalize_repo_url_preserves_distinct_paths() -> None:
    assert normalize_repo_url("https://github.com/a/b") != normalize_repo_url(
        "https://github.com/a/c"
    )


# --- Case identity ---


def test_case_id_is_deterministic_and_path_sensitive() -> None:
    first = compute_case_id("https://github.com/a/b", "c" * 40, "t")
    assert first == compute_case_id("https://github.com/a/b", "c" * 40, "t")
    assert first != compute_case_id("https://github.com/a/b", "c" * 40, "other")
    assert first != compute_case_id("https://github.com/a/c", "c" * 40, "t")
    assert len(first) == 16


def test_case_id_survives_repository_url_variants() -> None:
    variants = [
        "https://github.com/PointCloudLibrary/pcl",
        "https://github.com/PointCloudLibrary/pcl.git",
        "https://github.com/PointCloudLibrary/pcl/",
    ]
    ids = {
        compute_case_id(normalize_repo_url(variant), "d" * 40, "ply_reader_fuzzer")
        for variant in variants
    }
    assert len(ids) == 1


# --- Static rejection rules ---


def test_rejects_multi_commit_fix_string() -> None:
    record = make_record(fix_commit=f"{'a' * 40}\n{'b' * 39}")
    result = qualify([record])
    assert result.cases == ()
    assert [entry.reason for entry in result.rejected] == ["multi_commit_fix"]


def test_rejects_non_sha_fix_commit() -> None:
    result = qualify([make_record(fix_commit="1891")])
    assert [entry.reason for entry in result.rejected] == ["malformed_fix_commit"]


def test_arvo_language_is_not_used_to_scope_the_benchmark() -> None:
    """ARVO's language column is the OSS-Fuzz project setting, not the patch's.

    curl, libarchive, lcms, and net-snmp are C projects it labels ``c++``, so
    filtering on it would discard most real C cases. Static qualification
    therefore accepts both, and the C-only rule is applied against the diff.
    """
    assert len(qualify([make_record(language="c")]).cases) == 1
    assert len(qualify([make_record(language="c++")]).cases) == 1


def test_rejects_a_case_whose_crash_family_is_out_of_scope() -> None:
    result = qualify([make_record(crash_type="UNKNOWN READ")])

    assert result.cases == ()
    assert [entry.reason for entry in result.rejected] == ["out_of_scope_crash_family"]
    assert "UNKNOWN" in result.rejected[0].detail


def test_a_merged_case_survives_one_out_of_scope_label() -> None:
    """Scoping runs after merging, so a covered report rescues an UNKNOWN one."""
    records = [
        make_record(local_id=10, crash_type="UNKNOWN READ"),
        make_record(local_id=11, crash_type="Heap-buffer-overflow WRITE 4"),
    ]
    result = qualify(records)

    assert len(result.cases) == 1
    assert result.cases[0].arvo_local_ids == (10, 11)
    assert result.rejected == ()


def test_out_of_scope_rejection_accounts_for_every_merged_record() -> None:
    records = [
        make_record(local_id=10, crash_type="UNKNOWN READ"),
        make_record(local_id=11, crash_type="Segv on unknown address"),
    ]
    result = qualify(records)

    assert result.cases == ()
    assert result.stats.rejected_records == 2
    assert result.stats.accepted_records == 0
    assert (
        result.stats.rejected_records + result.stats.accepted_records
        == result.stats.input_records
    )


def test_rejects_submodule_fix() -> None:
    result = qualify([make_record(submodule_bug=True)])
    assert [entry.reason for entry in result.rejected] == ["submodule_fix"]


def test_rejects_missing_repository() -> None:
    result = qualify([make_record(repo_addr="")])
    assert [entry.reason for entry in result.rejected] == ["missing_repository"]


def test_rejects_missing_fuzz_target() -> None:
    result = qualify([make_record(fuzz_target="  ")])
    assert [entry.reason for entry in result.rejected] == ["missing_fuzz_target"]


def test_accepts_well_formed_record() -> None:
    result = qualify([make_record()])
    assert len(result.cases) == 1
    case = result.cases[0]
    assert case.repo_url == "https://github.com/example/lib"
    assert case.fix_commit == "a" * 40
    assert case.arvo_local_ids == (1,)
    assert case.parent_commit == ""


# --- Deduplication into multi-label cases ---


def test_duplicate_patch_and_target_merge_into_one_multi_label_case() -> None:
    records = [
        make_record(local_id=10, sanitizer="asan", crash_type="Heap-buffer-overflow READ 4"),
        make_record(local_id=11, sanitizer="msan", crash_type="Use-of-uninitialized-value"),
        make_record(
            local_id=12,
            repo_addr="https://github.com/example/lib",
            sanitizer="asan",
            crash_type="Heap-buffer-overflow READ 4",
        ),
    ]
    result = qualify(records)

    assert len(result.cases) == 1
    case = result.cases[0]
    assert case.arvo_local_ids == (10, 11, 12)
    assert case.sanitizers == ("asan", "msan")
    assert case.crash_types == (
        "Heap-buffer-overflow READ 4",
        "Use-of-uninitialized-value",
    )
    assert result.stats.merged_records == 2
    assert result.stats.accepted_records == 3
    assert result.stats.cases == 1


def test_different_fuzz_targets_stay_separate_cases() -> None:
    records = [
        make_record(local_id=10, fuzz_target="a_fuzzer"),
        make_record(local_id=11, fuzz_target="b_fuzzer"),
    ]
    result = qualify(records)
    assert len(result.cases) == 2


def test_qualification_is_order_independent() -> None:
    records = [
        make_record(local_id=30, fuzz_target="a_fuzzer"),
        make_record(local_id=10, fuzz_target="b_fuzzer"),
        make_record(local_id=20, fuzz_target="a_fuzzer"),
    ]
    forward = qualify(records)
    backward = qualify(list(reversed(records)))
    assert [case.case_id for case in forward.cases] == [
        case.case_id for case in backward.cases
    ]
    assert [case.arvo_local_ids for case in forward.cases] == [
        case.arvo_local_ids for case in backward.cases
    ]


def test_stats_account_for_every_input_record() -> None:
    records = [
        make_record(local_id=1),
        make_record(local_id=2, submodule_bug=True),
        make_record(local_id=3, fix_commit="not-a-sha"),
        make_record(local_id=4, fuzz_target="other_fuzzer"),
    ]
    result = qualify(records)
    stats = result.stats
    assert stats.input_records == 4
    assert stats.rejected_records + stats.accepted_records == stats.input_records
    assert stats.rejections_by_reason == {"malformed_fix_commit": 1, "submodule_fix": 1}
    assert stats.qualification_yield == pytest.approx(0.5)


# --- Release pinning ---


def test_get_release_rejects_unknown_tag() -> None:
    with pytest.raises(ArvoSyncError, match="Unknown ARVO release"):
        get_release("v0.0.0")


def test_pinned_release_metadata_matches_published_dataset() -> None:
    release = get_release()
    assert release.tag == "v3.0.0"
    assert release.record_count == 6138
    assert release.db_sha256.startswith("sha256:")


def _write_stub_db(path: Path, rows: list[tuple]) -> None:
    connection = sqlite3.connect(path)
    connection.execute(
        """
        CREATE TABLE arvo (
            localId INTEGER PRIMARY KEY, project TEXT NOT NULL, reproduced BOOLEAN,
            reproducer_vul TEXT, reproducer_fix TEXT, patch_located BOOLEAN,
            patch_url TEXT, verified BOOLEAN, fuzz_target TEXT, fuzz_engine TEXT,
            sanitizer TEXT, crash_type TEXT, crash_output TEXT, severity TEXT,
            report TEXT, fix_commit TEXT, language TEXT, repo_addr TEXT,
            submodule_bug BOOLEAN DEFAULT 0
        )
        """
    )
    connection.executemany(
        "INSERT INTO arvo (localId, project, fuzz_target, fuzz_engine, sanitizer,"
        " crash_type, crash_output, severity, report, fix_commit, language,"
        " repo_addr, submodule_bug, patch_url)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        rows,
    )
    connection.commit()
    connection.close()


def test_load_records_narrows_away_sanitizer_output(tmp_path: Path) -> None:
    db = tmp_path / "arvo.db"
    _write_stub_db(
        db,
        [
            (
                2,
                "proj",
                "t2",
                "afl",
                "msan",
                "Use-of-uninitialized-value",
                "SANITIZER OUTPUT SHOULD NEVER LEAVE THE DATABASE",
                "Medium",
                "https://issues.oss-fuzz.com/issues/2",
                "b" * 40,
                "c",
                "https://github.com/p/q",
                0,
                "",
            ),
            (
                1,
                "proj",
                "t1",
                "libfuzzer",
                "asan",
                "Heap-buffer-overflow READ 1",
                "SANITIZER OUTPUT",
                "High",
                "https://issues.oss-fuzz.com/issues/1",
                "a" * 40,
                "c++",
                "https://github.com/p/q",
                0,
                "",
            ),
        ],
    )
    records = load_records(db)

    assert [record.local_id for record in records] == [1, 2]
    assert not hasattr(records[0], "crash_output")
    assert "crash_output" not in records[0].model_dump()


def test_verify_database_rejects_digest_mismatch(tmp_path: Path) -> None:
    db = tmp_path / "arvo.db"
    _write_stub_db(db, [])
    with pytest.raises(ArvoSyncError, match="digest mismatch"):
        verify_database(db, RELEASE)


def test_verify_database_reports_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ArvoSyncError, match="not found"):
        verify_database(tmp_path / "absent.db", RELEASE)
