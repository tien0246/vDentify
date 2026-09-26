"""Import official AIxCC native C/C++ challenges into a pinned manifest."""

from __future__ import annotations

import hashlib
import logging
import os
import re
import subprocess
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, cast
from urllib.parse import quote

import httpx
import yaml
from pydantic import BaseModel

from vdentify.benchmark.language import classify_paths, is_native_source_language
from vdentify.benchmark.models import (
    BenchmarkCase,
    ChallengeMetadata,
    DatasetSummary,
    ExcludedCase,
    SourceLocation,
    VulnerabilityMetadata,
)
from vdentify.benchmark.workspace import BenchmarkWorkspace
from vdentify.cwe_taxonomy import cwe_catalog_path

AIXCC_ORGANIZATION = "AIxCyberChallenge"
AIXCC_REPOSITORY_PREFIX = "afc-"
AIXCC_API_URL = f"https://api.github.com/orgs/{AIXCC_ORGANIZATION}/repos"

#: Projects left out of the benchmark.
#:
#: Preprocessing decompiles every function in the binary, so its cost tracks
#: function count rather than size. Measured on this dataset: most cases take
#: 8-75 minutes, while wireshark has 100,020 functions and needs about 19 hours
#: per case -- twelve of them held every lane for a day and starved the other 45.
EXCLUDED_PROJECTS = frozenset({"wireshark"})

logger = logging.getLogger(__name__)


class DatasetError(RuntimeError):
    """Raised when official metadata cannot be imported soundly."""


def digest_bytes(payload: bytes) -> str:
    return f"sha256:{hashlib.sha256(payload).hexdigest()}"


def stable_id(*parts: str) -> str:
    payload = "\x1f".join(parts).encode()
    return hashlib.sha256(payload).hexdigest()[:16]


def write_jsonl(path: Path, entries: Iterable[BaseModel]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for entry in entries:
            handle.write(entry.model_dump_json())
            handle.write("\n")


def read_jsonl[ModelT: BaseModel](path: Path, model: type[ModelT]) -> tuple[ModelT, ...]:
    if not path.is_file():
        return ()
    entries: list[ModelT] = []
    with path.open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            if line.strip():
                try:
                    entries.append(model.model_validate_json(line))
                except ValueError as error:
                    msg = f"{path}:{number}: {error}"
                    raise DatasetError(msg) from error
    return tuple(entries)


def load_cases(
    workspace: BenchmarkWorkspace,
    *,
    platform: Literal["linux", "windows", "both"] = "linux",
) -> tuple[BenchmarkCase, ...]:
    """Return the case set every later stage builds, runs, and scores.

    The pinned manifest wins over whatever ``sync`` wrote. ``sync`` grows
    whenever upstream adds a branch, and it writes cases this pipeline cannot
    answer at all -- a build that produced no binary, a pair BinDiff reports no
    changed function for, a decompiler that does not return. Scoring counts
    those as misses, so a synced denominator moves with the build farm rather
    than with the analysis. Set ``VDENTIFY_BENCHMARK_ALL_CASES=1`` to measure
    the synced manifest instead.

    ``read_jsonl`` treats a missing file as an empty manifest, which would
    otherwise surface much later as "no benchmark cases match the requested
    filters" -- a filter error for what is really an unsynced workspace. The
    explicit check names the missing step instead.
    """
    if os.getenv("VDENTIFY_BENCHMARK_ALL_CASES", "").strip() != "1":
        from vdentify.benchmark.pinned_cases import pinned_cases

        cases = tuple(
            case for case in pinned_cases() if case.project not in EXCLUDED_PROJECTS
        )
    else:
        cases = read_jsonl(workspace.cases_path, BenchmarkCase)
        if not cases:
            msg = (
                f"no benchmark cases in {workspace.cases_path}; "
                "run 'vdentify-benchmark sync' to import the AIxCC manifest"
            )
            raise DatasetError(msg)
        cases = tuple(case for case in cases if case.project not in EXCLUDED_PROJECTS)

    linux_cases = tuple(case for case in cases if case.platform == "linux")
    if platform == "linux":
        return linux_cases
    from vdentify.benchmark.windows.cases import windows_case_variants

    windows_cases = windows_case_variants(linux_cases)
    if platform == "windows":
        return windows_cases
    if platform == "both":
        return (*linux_cases, *windows_cases)
    msg = f"unsupported benchmark platform: {platform}"
    raise DatasetError(msg)


class _Client:
    def __init__(self) -> None:
        headers = {"Accept": "application/vnd.github+json"}
        token = os.getenv("GITHUB_TOKEN") or os.getenv("GH_TOKEN")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self.client = httpx.Client(headers=headers, follow_redirects=True)

    def bytes(self, url: str) -> bytes:
        response = self.client.get(url)
        response.raise_for_status()
        return response.content

    def json(self, url: str, *, params: dict[str, str | int] | None = None):
        response = self.client.get(url, params=params)
        response.raise_for_status()
        return response.json()

    def close(self) -> None:
        self.client.close()


def _repository_names(client: _Client) -> tuple[str, ...]:
    names: list[str] = []
    page = 1
    while True:
        repositories = client.json(
            AIXCC_API_URL,
            params={"per_page": 100, "page": page, "type": "public"},
        )
        names.extend(
            str(repository["name"])
            for repository in repositories
            if str(repository.get("name", "")).startswith(AIXCC_REPOSITORY_PREFIX)
        )
        if len(repositories) < 100:
            break
        page += 1
    return tuple(sorted(names))


def _challenge_refs(repository: str) -> tuple[tuple[str, str], ...]:
    completed = subprocess.run(
        [
            "git",
            "ls-remote",
            "--heads",
            f"https://github.com/{AIXCC_ORGANIZATION}/{repository}.git",
            "refs/heads/challenges/*",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        msg = (
            f"could not list challenge branches for {repository}: "
            f"{completed.stderr.strip()}"
        )
        raise DatasetError(
            msg,
        )
    refs = []
    for line in completed.stdout.splitlines():
        commit, ref = line.split("\t", 1)
        refs.append((ref.removeprefix("refs/heads/"), commit))
    return tuple(sorted(refs))


def _raw_url(repository: str, branch: str, path: str) -> str:
    return (
        f"https://raw.githubusercontent.com/{AIXCC_ORGANIZATION}/"
        f"{repository}/{branch}/{path}"
    )


def _patch_path(
    client: _Client,
    *,
    repository: str,
    branch: str,
    prefix: str,
    patch_name: str,
) -> str:
    """Resolve a metadata patch name to one blob in the official branch tree."""
    tree_url = (
        f"https://api.github.com/repos/{AIXCC_ORGANIZATION}/"
        f"{repository}/git/trees/{quote(branch, safe='')}"
    )
    payload = client.json(tree_url, params={"recursive": "1"})
    if payload.get("truncated"):
        msg = f"{repository}:{branch} tree listing is truncated"
        raise DatasetError(msg)
    tree_paths = {
        str(item["path"])
        for item in payload.get("tree") or []
        if item.get("type") == "blob"
    }
    expected = f"{prefix}/{patch_name}"
    if expected in tree_paths:
        return expected
    basename = Path(patch_name).name
    matches = sorted(
        path
        for path in tree_paths
        if path.startswith(f"{prefix}/") and Path(path).name == basename
    )
    if len(matches) != 1:
        msg = (
            f"{repository}:{branch}:{prefix} expected one blob named "
            f"{basename!r}, found {matches}"
        )
        raise DatasetError(
            msg,
        )
    return matches[0]


def _locations(details: dict) -> tuple[SourceLocation, ...]:
    result = []
    for location in details.get("locations") or []:
        start = int(location.get("startLine") or 1)
        end = int(location.get("endLine") or start)
        result.append(
            SourceLocation(
                path=str(location["path_from_root"]),
                start_line=start,
                end_line=max(start, end),
            ),
        )
    return tuple(result)


def _vulnerability(
    client: _Client,
    *,
    repository: str,
    branch: str,
    vulnerability_id: str,
    raw_dir: Path,
) -> VulnerabilityMetadata:
    prefix = f".aixcc/vulns/{vulnerability_id}"
    metadata_bytes = client.bytes(
        _raw_url(repository, branch, f"{prefix}/vuln.yaml"),
    )
    metadata = yaml.safe_load(metadata_bytes) or {}
    patch_name = str((metadata.get("patch") or {}).get("good") or "")
    harness = str((metadata.get("pov") or {}).get("harness") or "")
    if not patch_name or not harness:
        msg = f"{repository}:{branch}:{vulnerability_id} has no good patch or harness"
        raise DatasetError(
            msg,
        )
    details = metadata.get("details") or {}
    location_language = classify_paths(
        str(location["path_from_root"])
        for location in details.get("locations") or []
    )
    patch_bytes = b""
    if is_native_source_language(location_language):
        patch_path = _patch_path(
            client,
            repository=repository,
            branch=branch,
            prefix=prefix,
            patch_name=patch_name,
        )
        patch_bytes = client.bytes(
            _raw_url(repository, branch, patch_path),
        )

    vulnerability_dir = raw_dir / "vulns" / vulnerability_id
    vulnerability_dir.mkdir(parents=True, exist_ok=True)
    (vulnerability_dir / "vuln.yaml").write_bytes(metadata_bytes)
    if patch_bytes:
        (vulnerability_dir / patch_name).parent.mkdir(parents=True, exist_ok=True)
        (vulnerability_dir / patch_name).write_bytes(patch_bytes)

    return VulnerabilityMetadata(
        vulnerability_id=vulnerability_id,
        name=str(metadata.get("name") or vulnerability_id),
        cwes=tuple(sorted({str(cwe) for cwe in details.get("cwes") or []})),
        description=str(details.get("description") or "").strip(),
        harness=harness,
        locations=_locations(details),
        good_patch=patch_name,
        patch_sha256=digest_bytes(patch_bytes) if patch_bytes else "",
    )


def _challenge(
    client: _Client,
    workspace: BenchmarkWorkspace,
    repository: str,
    branch: str,
    commit: str,
) -> ChallengeMetadata:
    metadata_bytes = client.bytes(
        _raw_url(repository, branch, ".aixcc/challenge.yaml"),
    )
    metadata = yaml.safe_load(metadata_bytes) or {}
    challenge_id = stable_id(repository, commit)
    raw_dir = workspace.dataset_dir / "raw" / challenge_id
    raw_dir.mkdir(parents=True, exist_ok=True)
    (raw_dir / "challenge.yaml").write_bytes(metadata_bytes)

    vulnerabilities = tuple(
        _vulnerability(
            client,
            repository=repository,
            branch=branch,
            vulnerability_id=str(vulnerability_id),
            raw_dir=raw_dir,
        )
        for vulnerability_id in metadata.get("vulnerabilities") or []
    )
    challenge_type = str(metadata.get("challenge_type") or "").split("#", 1)[0].strip()
    if challenge_type not in {"full", "delta"}:
        msg = f"{repository}:{branch} has unsupported challenge_type={challenge_type!r}"
        raise DatasetError(
            msg,
        )
    tooling_url = str(metadata.get("fuzz_tooling_url") or "")
    tooling_ref = str(metadata.get("fuzz_tooling_ref") or "")
    if not tooling_url or not tooling_ref:
        msg = f"{repository}:{branch} has no fuzz tooling reference"
        raise DatasetError(msg)

    return ChallengeMetadata(
        challenge_id=challenge_id,
        repository=repository,
        repository_url=f"https://github.com/{AIXCC_ORGANIZATION}/{repository}.git",
        branch=branch,
        commit=commit,
        name=str(metadata.get("name") or branch),
        project=str(metadata.get("fuzz_tooling_project_name") or ""),
        challenge_type=cast("Literal['full', 'delta']", challenge_type),
        base_ref=str(metadata.get("base_ref") or ""),
        delta_ref=str(metadata.get("delta_ref") or ""),
        fuzz_tooling_url=tooling_url,
        fuzz_tooling_ref=tooling_ref,
        harnesses=tuple(str(item) for item in metadata.get("harnesses") or []),
        vulnerabilities=vulnerabilities,
        metadata_sha256=digest_bytes(metadata_bytes),
    )


def _patch_paths(patch: bytes) -> tuple[str, ...]:
    paths: set[str] = set()
    for raw_line in patch.decode("utf-8", errors="replace").splitlines():
        if raw_line.startswith(("--- ", "+++ ")):
            value = raw_line[4:].split("\t", 1)[0]
            if value != "/dev/null":
                paths.add(value.removeprefix("a/").removeprefix("b/"))
    return tuple(sorted(paths))


def _cases_for_challenge(
    workspace: BenchmarkWorkspace, challenge: ChallengeMetadata,
) -> tuple[list[BenchmarkCase], list[ExcludedCase]]:
    cases: list[BenchmarkCase] = []
    excluded: list[ExcludedCase] = []
    raw_dir = workspace.dataset_dir / "raw" / challenge.challenge_id

    for vulnerability in challenge.vulnerabilities:
        patch_file = raw_dir / "vulns" / vulnerability.vulnerability_id / vulnerability.good_patch
        language = classify_paths(location.path for location in vulnerability.locations)
        paths = _patch_paths(patch_file.read_bytes()) if patch_file.is_file() else ()
        if is_native_source_language(language) and paths:
            language = classify_paths(paths)
        if not is_native_source_language(language) or not vulnerability.locations:
            excluded.append(
                ExcludedCase(
                    challenge_id=challenge.challenge_id,
                    repository=challenge.repository,
                    branch=challenge.branch,
                    reason=(
                        "unsupported_language"
                        if not is_native_source_language(language)
                        else "missing_source_location"
                    ),
                    detail=(
                        f"{vulnerability.vulnerability_id}: "
                        + (
                            f"changes {language} sources"
                            if not is_native_source_language(language)
                            else "metadata has no source locations"
                        )
                    ),
                ),
            )
            continue
        if not patch_file.is_file():
            excluded.append(
                ExcludedCase(
                    challenge_id=challenge.challenge_id,
                    repository=challenge.repository,
                    branch=challenge.branch,
                    reason="missing_good_patch",
                    detail=f"{vulnerability.vulnerability_id}: {patch_file}",
                ),
            )
            continue
        case_id = stable_id(
            challenge.challenge_id,
            vulnerability.vulnerability_id,
            vulnerability.harness,
        )
        cases.append(
            BenchmarkCase(
                case_id=case_id,
                challenge_id=challenge.challenge_id,
                kind="vulnerability",
                project=challenge.project,
                challenge_name=challenge.name,
                repository_url=challenge.repository_url,
                challenge_commit=challenge.commit,
                base_ref=challenge.base_ref,
                harness=vulnerability.harness,
                fuzz_tooling_url=challenge.fuzz_tooling_url,
                fuzz_tooling_ref=challenge.fuzz_tooling_ref,
                vulnerability_id=vulnerability.vulnerability_id,
                expected_cwes=vulnerability.cwes,
                locations=vulnerability.locations,
                patch_file=str(patch_file.relative_to(workspace.root)),
                patch_sha256=vulnerability.patch_sha256,
            ),
        )

    if challenge.vulnerabilities:
        return cases, excluded

    # A challenge that declares no vulnerability is not a hole in the dataset --
    # it is the control the rest of it needs. While every case carries a bug, a
    # run that reports a finding everywhere scores perfectly: the false-positive
    # and true-negative counters scoring already keeps stay zero, and so does the
    # MCC denominator, so the combined metric reports nothing at all.
    #
    # The pair is the challenge's own delta read backwards -- the delta state as
    # ``before``, ``base_ref`` as ``after`` -- which is the shape
    # ``build._prepare_sources`` already builds for a non-vulnerability case. It
    # puts the same question to the pipeline that every other case does: this
    # patch changed code, which weakness did it remove? Here the answer is none.
    #
    # Only a delta challenge has a prior state to read. A full one's ``base_ref``
    # names its own branch, so both sides of the pair would be the same tree, and
    # a case that cannot be answered wrongly measures nothing.
    if challenge.challenge_type == "delta" and challenge.harnesses:
        # The first declared harness. A vulnerability case inherits the harness
        # that reaches its bug; a challenge without one offers no such signal.
        # Which harness is built decides whether the changed functions are in the
        # analysed binary at all, so a negative that yields no candidates is
        # answered correctly for the wrong reason -- only the built pair shows it.
        harness = challenge.harnesses[0]
        cases.append(
            BenchmarkCase(
                case_id=stable_id(challenge.challenge_id, "", harness),
                challenge_id=challenge.challenge_id,
                kind="negative",
                project=challenge.project,
                challenge_name=challenge.name,
                repository_url=challenge.repository_url,
                challenge_commit=challenge.commit,
                base_ref=challenge.base_ref,
                harness=harness,
                fuzz_tooling_url=challenge.fuzz_tooling_url,
                fuzz_tooling_ref=challenge.fuzz_tooling_ref,
            ),
        )
        return cases, excluded

    excluded.append(
        ExcludedCase(
            challenge_id=challenge.challenge_id,
            repository=challenge.repository,
            branch=challenge.branch,
            reason="no_negative_pair",
            detail=(
                "challenge_type is not delta, so base_ref names no prior state"
                if challenge.challenge_type != "delta"
                else "challenge declares no harness to build"
            ),
        ),
    )
    return cases, excluded


def _without_republished_cases(
    cases: list[BenchmarkCase],
    challenges: list[ChallengeMetadata],
) -> tuple[list[BenchmarkCase], list[ExcludedCase]]:
    """Keep one case per synthetic bug.

    AIxCC carries a challenge into a later exhibition round by republishing it on
    a newer base commit: same vulnerability metadata, same official good patch,
    a second branch. Scoring counts cases, so both copies would count one bug
    twice, and their outcomes correlate rather than being two samples. The good
    patch is what identifies the bug -- the commit it applies to does not.

    The copy to keep is the one the later round published. A branch names the
    round it was cut for -- libxml2 carries Commentastrophe as both
    ``lx-ex1-delta-01`` and ``lx-delta-01``, and their READMEs place the first in
    Exhibition Round 1 and the second in Rounds 1 and 2 -- so an ``exN`` segment
    marks the superseded packaging. Nothing else in the metadata orders them, and
    sorted input keeps the remaining choice reproducible.
    """
    branches = {challenge.challenge_id: challenge for challenge in challenges}

    def supersession(case: BenchmarkCase) -> tuple[int, str]:
        challenge = branches.get(case.challenge_id)
        branch = challenge.branch if challenge else ""
        return (1 if re.search(r"-ex\d+-", branch) else 0, case.case_id)

    kept: dict[str, BenchmarkCase] = {}
    unique: list[BenchmarkCase] = []
    duplicates: list[ExcludedCase] = []
    for case in sorted(cases, key=supersession):
        first = kept.setdefault(case.patch_sha256, case) if case.patch_sha256 else case
        if first is case:
            unique.append(case)
            continue
        challenge = branches.get(case.challenge_id)
        duplicates.append(
            ExcludedCase(
                challenge_id=case.challenge_id,
                repository=challenge.repository if challenge else "",
                branch=challenge.branch if challenge else "",
                reason="republished_vulnerability",
                detail=(
                    f"{case.vulnerability_id} carries the good patch already "
                    f"benchmarked as case {first.case_id}"
                ),
            ),
        )
    unique.sort(key=lambda item: item.case_id)
    return unique, duplicates


def sync_dataset(
    workspace: BenchmarkWorkspace, *, force: bool = False,
) -> DatasetSummary:
    """Fetch and pin all official native AIxCC challenge metadata."""
    workspace.ensure()
    if workspace.summary_path.is_file() and not force:
        return DatasetSummary.model_validate_json(
            workspace.summary_path.read_text(encoding="utf-8"),
        )

    client = _Client()
    challenges: list[ChallengeMetadata] = []
    cases: list[BenchmarkCase] = []
    excluded: list[ExcludedCase] = []
    repositories = _repository_names(client)
    try:
        for repository in repositories:
            try:
                refs = _challenge_refs(repository)
            except DatasetError as error:
                logger.warning("Excluding %s: %s", repository, error)
                excluded.append(
                    ExcludedCase(
                        challenge_id=stable_id(repository, "challenge-refs"),
                        repository=repository,
                        branch="",
                        reason="challenge_discovery_failed",
                        detail=str(error),
                    ),
                )
                continue
            for branch, commit in refs:
                try:
                    challenge = _challenge(
                        client, workspace, repository, branch, commit,
                    )
                    challenge_cases, challenge_excluded = _cases_for_challenge(
                        workspace, challenge,
                    )
                except (
                    DatasetError,
                    httpx.HTTPStatusError,
                    OSError,
                    ValueError,
                    yaml.YAMLError,
                ) as error:
                    logger.warning(
                        "Excluding %s:%s: %s", repository, branch, error,
                    )
                    excluded.append(
                        ExcludedCase(
                            challenge_id=stable_id(repository, commit),
                            repository=repository,
                            branch=branch,
                            reason="invalid_challenge_metadata",
                            detail=str(error),
                        ),
                    )
                    continue
                challenges.append(challenge)
                cases.extend(challenge_cases)
                excluded.extend(challenge_excluded)
    finally:
        client.close()

    cwe_catalog = cwe_catalog_path().read_bytes()
    challenges.sort(key=lambda item: item.challenge_id)
    cases.sort(key=lambda item: item.case_id)
    cases, duplicates = _without_republished_cases(cases, challenges)
    excluded.extend(duplicates)
    excluded.sort(key=lambda item: (item.challenge_id, item.reason, item.detail))
    write_jsonl(workspace.challenges_path, challenges)
    write_jsonl(workspace.cases_path, cases)
    write_jsonl(workspace.excluded_path, excluded)

    summary = DatasetSummary(
        generated_at=datetime.now(UTC).isoformat(),
        organization=AIXCC_ORGANIZATION,
        repositories=len(repositories),
        challenges=len(challenges),
        cases=len(cases),
        vulnerability_cases=sum(case.kind == "vulnerability" for case in cases),
        negative_cases=sum(case.kind == "negative" for case in cases),
        excluded=len(excluded),
        cwe_catalog_sha256=digest_bytes(cwe_catalog),
    )
    workspace.summary_path.write_text(
        summary.model_dump_json(indent=2) + "\n", encoding="utf-8",
    )
    return summary
