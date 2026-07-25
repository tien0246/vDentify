"""Git-verified qualification tests against real local repositories."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from patchpoc.benchmark.git import (
    ensure_commit,
    qualify_commit,
    qualify_repository_commit,
    repo_cache_path,
)


def git(repo: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
        env={
            "PATH": "/usr/bin:/bin:/usr/local/bin",
            "HOME": str(repo),
            "GIT_AUTHOR_NAME": "Benchmark",
            "GIT_AUTHOR_EMAIL": "benchmark@example.invalid",
            "GIT_COMMITTER_NAME": "Benchmark",
            "GIT_COMMITTER_EMAIL": "benchmark@example.invalid",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_SYSTEM": "/dev/null",
        },
    )
    return completed.stdout


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A repository with a linear history and a merge commit on top."""
    root = tmp_path / "upstream"
    root.mkdir()
    git(root, "init", "--quiet", "--initial-branch=main")

    (root / "lib.c").write_text("int f(int n) { return n; }\n")
    git(root, "add", "lib.c")
    git(root, "commit", "--quiet", "-m", "base")

    (root / "lib.c").write_text("int f(int n) { if (n < 0) return 0; return n; }\n")
    git(root, "add", "lib.c")
    git(root, "commit", "--quiet", "-m", "guard negative input")

    git(root, "checkout", "--quiet", "-b", "side", "HEAD~1")
    (root / "other.c").write_text("int g(void) { return 1; }\n")
    git(root, "add", "other.c")
    git(root, "commit", "--quiet", "-m", "side work")

    git(root, "checkout", "--quiet", "main")
    git(root, "merge", "--quiet", "--no-ff", "-m", "merge side", "side")
    return root


def rev(repo: Path, ref: str) -> str:
    return git(repo, "rev-parse", ref).strip()


def test_single_parent_fix_commit_qualifies(repo: Path) -> None:
    fix = rev(repo, "main~1")
    outcome = qualify_commit(repo, fix)

    assert outcome.ok
    assert outcome.parent_commit == rev(repo, "main~2")
    assert outcome.source_diff_sha256.startswith("sha256:")
    with pytest.raises(ValueError, match="no rejection reason"):
        outcome.rejection_reason()


def test_source_diff_digest_is_stable_and_content_bound(repo: Path) -> None:
    fix = rev(repo, "main~1")
    first = qualify_commit(repo, fix)
    second = qualify_commit(repo, fix)
    assert first.source_diff_sha256 == second.source_diff_sha256

    other = qualify_commit(repo, rev(repo, "side"))
    assert other.source_diff_sha256 != first.source_diff_sha256


def test_merge_commit_is_rejected(repo: Path) -> None:
    outcome = qualify_commit(repo, rev(repo, "main"))

    assert not outcome.ok
    assert outcome.rejection_reason() == "merge_commit"
    assert "2 parents" in outcome.detail


def test_unknown_commit_is_rejected(repo: Path) -> None:
    outcome = qualify_commit(repo, "0" * 40)

    assert not outcome.ok
    assert outcome.rejection_reason() == "unknown_commit"


def test_empty_source_diff_is_rejected(repo: Path) -> None:
    git(repo, "commit", "--quiet", "--allow-empty", "-m", "no source change")
    outcome = qualify_commit(repo, rev(repo, "HEAD"))

    assert not outcome.ok
    assert outcome.rejection_reason() == "empty_source_diff"


def test_a_diff_with_non_utf8_bytes_still_qualifies(repo: Path) -> None:
    """Source files are not all UTF-8; a latin-1 byte must not abort qualification."""
    (repo / "legacy.c").write_bytes(b'/* copyright \xa9 2001 */\nint h(void){return 1;}\n')
    git(repo, "add", "legacy.c")
    git(repo, "commit", "--quiet", "-m", "add legacy source")
    added = rev(repo, "HEAD")

    (repo / "legacy.c").write_bytes(b'/* copyright \xa9 2001 */\nint h(void){return 2;}\n')
    git(repo, "add", "legacy.c")
    git(repo, "commit", "--quiet", "-m", "change legacy source")

    outcome = qualify_commit(repo, rev(repo, "HEAD"))

    assert outcome.ok
    assert outcome.parent_commit == added
    assert outcome.source_diff_sha256.startswith("sha256:")


def test_diff_digest_covers_raw_bytes_not_a_lossy_decode(repo: Path) -> None:
    """Two diffs differing only in undecodable bytes must hash differently."""
    (repo / "a.c").write_bytes(b"\xa9\n")
    git(repo, "add", "a.c")
    git(repo, "commit", "--quiet", "-m", "first byte")
    first = qualify_commit(repo, rev(repo, "HEAD"))

    (repo / "a.c").write_bytes(b"\xb5\n")
    git(repo, "add", "a.c")
    git(repo, "commit", "--quiet", "-m", "second byte")
    second = qualify_commit(repo, rev(repo, "HEAD"))

    assert first.ok and second.ok
    assert first.source_diff_sha256 != second.source_diff_sha256


def commit_file(repo: Path, name: str, body: str, message: str) -> str:
    (repo / name).write_text(body)
    git(repo, "add", name)
    git(repo, "commit", "--quiet", "-m", message)
    return rev(repo, "HEAD")


def test_a_patch_touching_only_c_sources_is_classified_c(repo: Path) -> None:
    commit_file(repo, "mod.c", "int a(void){return 1;}\n", "add c")
    commit_file(repo, "mod.c", "int a(void){return 2;}\n", "change c")

    outcome = qualify_commit(repo, rev(repo, "HEAD"))

    assert outcome.ok
    assert outcome.language == "c"
    assert outcome.changed_paths == ("mod.c",)


def test_a_patch_touching_a_cpp_source_is_classified_cpp(repo: Path) -> None:
    commit_file(repo, "mod.cc", "int a(){return 1;}\n", "add cc")
    commit_file(repo, "mod.cc", "int a(){return 2;}\n", "change cc")

    outcome = qualify_commit(repo, rev(repo, "HEAD"))

    assert outcome.ok
    assert outcome.language == "c++"


def test_a_patch_touching_a_cpp_header_is_classified_cpp(repo: Path) -> None:
    """The harfbuzz shape: the change is confined to a .hh template header."""
    commit_file(repo, "tmpl.hh", "template<class T> T f(T x){return x;}\n", "add hh")
    commit_file(repo, "tmpl.hh", "template<class T> T f(T x){return x+1;}\n", "change hh")

    outcome = qualify_commit(repo, rev(repo, "HEAD"))

    assert outcome.language == "c++"


def test_a_patch_spanning_both_languages_is_mixed(repo: Path) -> None:
    commit_file(repo, "a.c", "int a(void){return 1;}\n", "add c")
    commit_file(repo, "b.cc", "int b(){return 1;}\n", "add cc")
    (repo / "a.c").write_text("int a(void){return 2;}\n")
    (repo / "b.cc").write_text("int b(){return 2;}\n")
    git(repo, "add", "a.c", "b.cc")
    git(repo, "commit", "--quiet", "-m", "change both")

    outcome = qualify_commit(repo, rev(repo, "HEAD"))

    assert outcome.language == "mixed"
    assert outcome.changed_paths == ("a.c", "b.cc")


def test_a_patch_touching_no_source_carries_no_language(repo: Path) -> None:
    commit_file(repo, "README.md", "docs\n", "add docs")
    commit_file(repo, "README.md", "more docs\n", "change docs")

    outcome = qualify_commit(repo, rev(repo, "HEAD"))

    assert outcome.ok
    assert outcome.language == "unknown"


def test_a_rejected_commit_carries_no_language(repo: Path) -> None:
    outcome = qualify_commit(repo, rev(repo, "main"))  # the merge commit

    assert not outcome.ok
    assert outcome.language == "unknown"
    assert outcome.changed_paths == ()


def test_host_git_cannot_block_on_a_credential_prompt() -> None:
    """Qualification fetches hundreds of third-party repos, eight at a time.

    A repository that has gone private must fail fast rather than block every
    worker on a shared terminal for the full fetch timeout.
    """
    from patchpoc.benchmark.git import _NON_INTERACTIVE_ENV

    assert _NON_INTERACTIVE_ENV["GIT_TERMINAL_PROMPT"] == "0"
    assert _NON_INTERACTIVE_ENV["GIT_ASKPASS"] == ""
    assert "BatchMode=yes" in _NON_INTERACTIVE_ENV["GIT_SSH_COMMAND"]


def test_read_diff_returns_raw_bytes(repo: Path) -> None:
    from patchpoc.benchmark.git import read_diff

    diff = read_diff(repo, rev(repo, "main~2"), rev(repo, "main~1"))
    assert isinstance(diff, bytes)
    assert b"lib.c" in diff


def test_ensure_commit_fetches_only_what_is_needed(repo: Path, tmp_path: Path) -> None:
    cache = tmp_path / "repos"
    fix = rev(repo, "main~1")

    fetched = ensure_commit(repo.as_uri(), fix, cache)

    assert fetched == repo_cache_path(repo.as_uri(), cache)
    assert qualify_commit(fetched, fix).ok
    assert (fetched / "shallow").is_file()


def test_ensure_commit_reuses_a_cached_repository(repo: Path, tmp_path: Path) -> None:
    cache = tmp_path / "repos"
    fix = rev(repo, "main~1")

    first = ensure_commit(repo.as_uri(), fix, cache)
    second = ensure_commit(repo.as_uri(), fix, cache)
    assert first == second


def test_qualify_repository_commit_reports_an_unreachable_repository(
    tmp_path: Path,
) -> None:
    outcome = qualify_repository_commit(
        (tmp_path / "absent").as_uri(), "a" * 40, tmp_path / "repos"
    )

    assert not outcome.ok
    assert outcome.rejection_reason() == "unknown_commit"
    assert "fetch failed" in outcome.detail


def test_qualify_repository_commit_end_to_end(repo: Path, tmp_path: Path) -> None:
    outcome = qualify_repository_commit(
        repo.as_uri(), rev(repo, "main~1"), tmp_path / "repos"
    )

    assert outcome.ok
    assert outcome.parent_commit == rev(repo, "main~2")
