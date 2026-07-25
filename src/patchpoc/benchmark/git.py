"""Git-verified qualification: parent resolution and source-diff hashing.

Static qualification cannot tell a merge commit from an ordinary one, nor an
existing commit from a dangling reference. This module answers those questions
against real git objects, and records the exact
``parent(fix_commit) -> fix_commit`` pair together with the SHA-256 of the
source diff that pair produces.

Only two commits are ever needed, so the default path is a depth-2 fetch of the
fix commit into a bare repository rather than a full mirror. Hosts differ in
whether they serve an arbitrary commit SHA to a client: this is an unavoidable
external boundary, so a host that refuses the cheap fetch falls back to
fetching all branches. The fallback is a capability difference between git
servers, not a guess about the data.
"""

from __future__ import annotations

import hashlib
import logging
import os
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path

from patchpoc.benchmark.diffmap import parse_unified_diff
from patchpoc.benchmark.language import SourceLanguage, classify_paths
from patchpoc.benchmark.models import RejectionReason

logger = logging.getLogger(__name__)

_FETCH_TIMEOUT_SECONDS = 1800
_COMMAND_TIMEOUT_SECONDS = 300
_SHALLOW_DEPTH = 2

# Qualification fetches from hundreds of third-party hosts in parallel. A
# repository that has since gone private would otherwise block on a credential
# prompt for the full fetch timeout, with every worker thread contending for the
# same terminal.
_NON_INTERACTIVE_ENV = {
    **os.environ,
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_ASKPASS": "",
    "SSH_ASKPASS": "",
    "GIT_SSH_COMMAND": "ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new",
}


# Repositories whose branches have already been fetched in full this process.
_fully_fetched: set[str] = set()
_full_fetch_lock = threading.Lock()


class GitError(RuntimeError):
    """Raised when a git command fails or a repository cannot be prepared."""


@dataclass(frozen=True)
class CommitQualification:
    """Outcome of qualifying one fix commit against its repository."""

    ok: bool
    parent_commit: str = ""
    source_diff_sha256: str = ""
    language: SourceLanguage = "unknown"
    changed_paths: tuple[str, ...] = ()
    reason: RejectionReason | None = None
    detail: str = ""

    def rejection_reason(self) -> RejectionReason:
        """The reason this commit failed qualification."""
        if self.reason is None:
            raise ValueError("Commit qualified; there is no rejection reason")
        return self.reason


def _git(
    repo: Path | None, *args: str, timeout: int = _COMMAND_TIMEOUT_SECONDS
) -> subprocess.CompletedProcess[bytes]:
    """Run a git command and capture raw bytes.

    Output is never decoded as text here. Source files across these projects are
    not all UTF-8, so a diff can contain arbitrary bytes; decoding eagerly would
    fail on valid repositories.
    """
    command = ["git"] if repo is None else ["git", "-C", str(repo)]
    return subprocess.run(
        [*command, *args],
        capture_output=True,
        timeout=timeout,
        check=False,
        env=_NON_INTERACTIVE_ENV,
    )


def _text(payload: bytes) -> str:
    """Decode git output for parsing, never for hashing."""
    return payload.decode("utf-8", errors="replace")


def run_git(repo: Path, *args: str, timeout: int = _COMMAND_TIMEOUT_SECONDS) -> str:
    """Run a git command inside ``repo`` and return stdout, raising on failure."""
    completed = _git(repo, *args, timeout=timeout)
    if completed.returncode != 0:
        raise GitError(
            f"git {' '.join(args)} failed in {repo} "
            f"(exit {completed.returncode}): {_text(completed.stderr).strip()}"
        )
    return _text(completed.stdout)


def repo_cache_path(repo_url: str, cache_dir: Path) -> Path:
    """Stable cache location for one repository URL."""
    slug = hashlib.sha256(repo_url.encode("utf-8")).hexdigest()[:20]
    return cache_dir / f"{slug}.git"


def _ensure_bare_repo(repo_url: str, cache_dir: Path) -> Path:
    """Create, or reuse, an empty bare repository pointed at ``repo_url``."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    repo = repo_cache_path(repo_url, cache_dir)
    if repo.is_dir():
        return repo

    init = _git(None, "init", "--bare", "--quiet", str(repo))
    if init.returncode != 0:
        raise GitError(f"git init --bare {repo} failed: {_text(init.stderr).strip()}")
    remote = _git(repo, "remote", "add", "origin", repo_url)
    if remote.returncode != 0:
        raise GitError(
            f"git remote add origin {repo_url} failed: {_text(remote.stderr).strip()}"
        )
    return repo


def _has_commit(repo: Path, commit: str) -> bool:
    return _git(repo, "cat-file", "-e", f"{commit}^{{commit}}").returncode == 0


def ensure_commit(repo_url: str, fix_commit: str, cache_dir: Path) -> Path:
    """Make ``fix_commit`` and its parents available locally; return the repo path.

    A depth-2 fetch is attempted first because qualification only reads the fix
    commit and its parent. Hosts that refuse to serve a bare SHA fall back to
    fetching every branch.
    """
    repo = _ensure_bare_repo(repo_url, cache_dir)
    if _has_commit(repo, fix_commit):
        return repo

    shallow = _git(
        repo,
        "fetch",
        "--no-tags",
        "--quiet",
        f"--depth={_SHALLOW_DEPTH}",
        "origin",
        fix_commit,
        timeout=_FETCH_TIMEOUT_SECONDS,
    )
    if shallow.returncode == 0 and _has_commit(repo, fix_commit):
        return repo

    # Some hosts refuse to serve a bare SHA, so every case in such a repository
    # falls through to fetching all branches. That is expensive on a large
    # repository and identical every time, so it is done at most once per
    # process; a commit still missing afterwards is missing for good.
    with _full_fetch_lock:
        already_fetched = str(repo) in _fully_fetched
    if already_fetched:
        raise GitError(
            f"{repo_url} does not contain commit {fix_commit} "
            "(all branches already fetched)"
        )

    logger.debug(
        "Depth-%d fetch of %s from %s was refused; fetching all branches",
        _SHALLOW_DEPTH,
        fix_commit,
        repo_url,
    )
    full = _git(
        repo,
        "fetch",
        "--no-tags",
        "--quiet",
        "origin",
        "+refs/heads/*:refs/remotes/origin/*",
        timeout=_FETCH_TIMEOUT_SECONDS,
    )
    with _full_fetch_lock:
        _fully_fetched.add(str(repo))
    if full.returncode != 0:
        raise GitError(
            f"Could not fetch {fix_commit} from {repo_url}: {_text(full.stderr).strip()}"
        )
    if not _has_commit(repo, fix_commit):
        raise GitError(f"{repo_url} does not contain commit {fix_commit}")
    return repo


def qualify_commit(repo: Path, fix_commit: str) -> CommitQualification:
    """Confirm ``fix_commit`` exists, has exactly one parent, and changes source.

    The returned ``source_diff_sha256`` hashes the diff of the exact
    ``parent -> fix`` pair, so a benchmark case stays reproducible even if the
    upstream branch is later rewritten.
    """
    parents_result = _git(repo, "rev-list", "--parents", "-n", "1", fix_commit)
    if parents_result.returncode != 0:
        return CommitQualification(
            ok=False,
            reason="unknown_commit",
            detail=_text(parents_result.stderr).strip()
            or f"{fix_commit} is not resolvable",
        )

    parents = _text(parents_result.stdout).split()
    if not parents or parents[0] != fix_commit:
        return CommitQualification(
            ok=False,
            reason="unknown_commit",
            detail=f"rev-list did not resolve {fix_commit} in {repo}",
        )

    parent_commits = parents[1:]
    if len(parent_commits) != 1:
        return CommitQualification(
            ok=False,
            reason="merge_commit",
            detail=f"{fix_commit} has {len(parent_commits)} parents; a case needs one",
        )
    parent = parent_commits[0]

    diff_result = _git(repo, "diff", "--no-color", "--no-ext-diff", parent, fix_commit)
    if diff_result.returncode != 0:
        return CommitQualification(
            ok=False,
            reason="unknown_commit",
            detail=_text(diff_result.stderr).strip()
            or f"cannot diff {parent}..{fix_commit}",
        )

    diff = diff_result.stdout
    if not diff.strip():
        return CommitQualification(
            ok=False,
            reason="empty_source_diff",
            detail=f"{parent}..{fix_commit} produces no source diff",
        )

    # The digest covers the raw diff bytes, so it is byte-exact and independent
    # of any source-file encoding.
    digest = hashlib.sha256(diff).hexdigest()

    changes = parse_unified_diff(diff.decode("utf-8", errors="replace"))
    paths = tuple(
        sorted(
            {change.before_path for change in changes if change.before_path}
            | {change.after_path for change in changes if change.after_path}
        )
    )
    return CommitQualification(
        ok=True,
        parent_commit=parent,
        source_diff_sha256=f"sha256:{digest}",
        language=classify_paths(paths),
        changed_paths=paths,
    )


def read_diff(repo: Path, parent_commit: str, fix_commit: str) -> bytes:
    """Return the raw ``parent -> fix`` diff bytes."""
    result = _git(repo, "diff", "--no-color", "--no-ext-diff", parent_commit, fix_commit)
    if result.returncode != 0:
        raise GitError(
            f"git diff {parent_commit}..{fix_commit} failed in {repo}: "
            f"{_text(result.stderr).strip()}"
        )
    return result.stdout


def qualify_repository_commit(
    repo_url: str, fix_commit: str, cache_dir: Path
) -> CommitQualification:
    """Fetch what is needed and qualify one commit, reporting fetch failures."""
    try:
        repo = ensure_commit(repo_url, fix_commit, cache_dir)
    except (GitError, OSError, subprocess.TimeoutExpired) as error:
        return CommitQualification(
            ok=False, reason="unknown_commit", detail=f"fetch failed: {error}"
        )
    try:
        return qualify_commit(repo, fix_commit)
    except subprocess.TimeoutExpired as error:
        return CommitQualification(
            ok=False, reason="unknown_commit", detail=f"git timed out: {error}"
        )
