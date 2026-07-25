"""Case preparation: build both revisions, derive the oracle, then strip.

Order matters here and is not negotiable. The oracle is derived from the
unstripped builds, and only then is the binary the agent will see stripped, with
the strip verified to have left ``.text`` byte-identical while removing the
symbol table and every debug section. A case whose stripped binary does not
satisfy that is rejected rather than measured, because an oracle address that no
longer lands in the same code is not ground truth.

The exclusion rules are the ones the benchmark design requires: a patch that does
not reach the target, an unchanged binary, an ambiguous source-to-binary mapping,
or a build that fails. Each is recorded with its reason so dataset yield is
measurable rather than assumed.
"""

from __future__ import annotations

import logging
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from patchpoc.benchmark import provenance as provenance_module
from patchpoc.benchmark.build import (
    BuildConfig,
    BuildOutcome,
    build_revision,
    image_for_case,
    pull_image,
)
from patchpoc.benchmark.diffmap import changed_lines_by_path, parse_unified_diff
from patchpoc.benchmark.git import GitError, ensure_commit, read_diff
from patchpoc.benchmark.language import combine, is_source_path
from patchpoc.benchmark.models import BenchmarkCase, RejectedRecord, RejectionReason
from patchpoc.benchmark.oracle import (
    BinaryOracle,
    MappingAmbiguous,
    OracleError,
    StripVerification,
    detect_sanitizers,
    extract_oracle,
    strip_binary,
    verify_stripped,
)
from patchpoc.benchmark.workspace import BUILD_FILENAME, BenchmarkWorkspace

logger = logging.getLogger(__name__)

_STRICT = ConfigDict(extra="forbid", strict=True, frozen=True)

BEFORE_BINARY = "before"
AFTER_BINARY = "after"
UNSTRIPPED_SUFFIX = ".unstripped"


class CaseOracle(BaseModel):
    """Complete ground truth for one prepared case."""

    model_config = _STRICT

    case_id: str = Field(pattern=r"^[0-9a-f]{16}$")
    fuzz_target: str = Field(min_length=1)
    parent_commit: str = Field(min_length=1)
    fix_commit: str = Field(min_length=1)
    source_diff_sha256: str = Field(min_length=1)
    changed_source_files: tuple[str, ...] = Field(default=())
    before: BinaryOracle
    after: BinaryOracle
    strip_before: StripVerification
    strip_after: StripVerification

    @property
    def affected_functions(self) -> tuple[str, ...]:
        """Functions the patch changed, across both binaries."""
        return tuple(
            sorted(set(self.before.changed_functions) | set(self.after.changed_functions))
        )


class CaseBuildRecord(BaseModel):
    """What was built for one case, and whether it qualified."""

    model_config = _STRICT

    case_id: str = Field(pattern=r"^[0-9a-f]{16}$")
    project: str = Field(min_length=1)
    fuzz_target: str = Field(min_length=1)
    image: str = Field(min_length=1)
    image_digest: str = Field(default="")
    build_config: dict[str, str] = Field(default_factory=dict)
    outcomes: tuple[BuildOutcome, ...] = Field(default=())
    ok: bool = False
    reason: RejectionReason | None = None
    detail: str = Field(default="")
    affected_functions: tuple[str, ...] = Field(default=())
    provenance: provenance_module.Provenance | None = None


def _rejection(case: BenchmarkCase, reason: RejectionReason, detail: str) -> RejectedRecord:
    return RejectedRecord(
        local_ids=case.arvo_local_ids,
        case_id=case.case_id,
        project=case.project,
        reason=reason,
        detail=detail,
    )


def changed_source_lines(
    case: BenchmarkCase, repo_cache: Path
) -> tuple[dict[str, frozenset[int]], dict[str, frozenset[int]], tuple[str, ...]]:
    """Return before-side lines, after-side lines, and every changed path."""
    repo = ensure_commit(case.repo_url, case.fix_commit, repo_cache)
    diff = read_diff(repo, case.parent_commit, case.fix_commit)
    changes = parse_unified_diff(diff.decode("utf-8", errors="replace"))

    # Only compilable sources can appear in a line table. A patch routinely
    # touches test fixtures, documentation, and build files; carrying them into
    # the oracle would report their absence as a source-to-binary mapping
    # failure, which is exactly what `patch_not_in_binary` is meant to detect.
    before = {
        path: lines
        for path, lines in changed_lines_by_path(changes, "before").items()
        if is_source_path(path)
    }
    after = {
        path: lines
        for path, lines in changed_lines_by_path(changes, "after").items()
        if is_source_path(path)
    }
    paths = tuple(sorted(set(before) | set(after)))
    return before, after, paths


def reusable_binaries(
    case: BenchmarkCase, build_dir: Path, settings: BuildConfig
) -> tuple[tuple[BuildOutcome, ...], str] | None:
    """Return a prior build's outcomes when its binaries can be reused.

    Container builds cost minutes to hours, while deriving an oracle from the
    resulting binaries costs seconds. When the oracle logic changes, rebuilding
    is pure waste: the binaries are a pure function of the revision and the build
    configuration, both of which are checked here. A configuration change or a
    missing binary falls through to a real build.
    """
    record_path = build_dir / BUILD_FILENAME
    unstripped = {
        role: build_dir / f"{role}{UNSTRIPPED_SUFFIX}"
        for role in (BEFORE_BINARY, AFTER_BINARY)
    }
    if not record_path.is_file() or not all(path.is_file() for path in unstripped.values()):
        return None

    try:
        previous = CaseBuildRecord.model_validate_json(
            record_path.read_text(encoding="utf-8")
        )
    except ValueError as error:
        logger.warning("Ignoring unreadable build record %s: %s", record_path, error)
        return None

    if previous.build_config != settings.fingerprint():
        logger.info("%s build configuration changed; rebuilding", case.case_id)
        return None

    wanted = {BEFORE_BINARY: case.parent_commit, AFTER_BINARY: case.fix_commit}
    by_role = {outcome.role: outcome for outcome in previous.outcomes}
    for role, revision in wanted.items():
        outcome = by_role.get(role)
        if outcome is None or not outcome.ok or outcome.revision != revision:
            return None

    logger.info("%s reusing binaries from the previous build", case.case_id)
    return previous.outcomes, previous.image_digest


def prepare_case(
    case: BenchmarkCase,
    workspace: BenchmarkWorkspace,
    *,
    config: BuildConfig | None = None,
    project_root: Path | None = None,
    keep_unstripped: bool = True,
    rebuild_binaries: bool = False,
) -> tuple[CaseBuildRecord, CaseOracle | None, RejectedRecord | None]:
    """Build both revisions of a case, derive its oracle, and strip its binaries.

    Binaries already on disk from a matching revision and configuration are
    reused unless ``rebuild_binaries`` is set, so changing the oracle does not
    force hours of container builds.
    """
    settings = config or BuildConfig()
    image = image_for_case(case, settings)
    build_dir = workspace.case_build_dir(case.case_id)
    build_dir.mkdir(parents=True, exist_ok=True)

    def stamp_for(image_digest: str) -> provenance_module.Provenance:
        """Provenance for this case, including whatever artifacts now exist."""
        return provenance_module.capture(
            project_root or Path(__file__).resolve().parents[3],
            config_fingerprint=provenance_module.preprocessing_fingerprint(
                settings.fingerprint()
            ),
            image_digests={image: image_digest} if image_digest else {},
            artifact_hashes=provenance_module.hash_artifacts(
                {
                    "before": build_dir / BEFORE_BINARY,
                    "after": build_dir / AFTER_BINARY,
                    "before.unstripped": build_dir / f"{BEFORE_BINARY}{UNSTRIPPED_SUFFIX}",
                    "after.unstripped": build_dir / f"{AFTER_BINARY}{UNSTRIPPED_SUFFIX}",
                }
            ),
        )

    def record(
        outcomes: tuple[BuildOutcome, ...],
        *,
        ok: bool = False,
        reason: RejectionReason | None = None,
        detail: str = "",
        image_digest: str = "",
        affected: tuple[str, ...] = (),
    ) -> CaseBuildRecord:
        return CaseBuildRecord(
            case_id=case.case_id,
            project=case.project,
            fuzz_target=case.fuzz_target,
            image=image,
            image_digest=image_digest,
            build_config=settings.fingerprint(),
            outcomes=outcomes,
            ok=ok,
            reason=reason,
            detail=detail,
            affected_functions=affected,
            provenance=stamp_for(image_digest),
        )

    if not case.parent_commit or not case.source_diff_sha256:
        return (
            record((), reason="unknown_commit", detail="case was never git-qualified"),
            None,
            _rejection(
                case, "unknown_commit", "run qualify --git-verify before building"
            ),
        )

    try:
        before_lines, after_lines, changed_paths = changed_source_lines(
            case, workspace.repo_cache
        )
    except GitError as error:
        return (
            record((), reason="unknown_commit", detail=str(error)),
            None,
            _rejection(case, "unknown_commit", str(error)),
        )

    if not changed_paths:
        return (
            record((), reason="empty_source_diff", detail="the diff touches no lines"),
            None,
            _rejection(case, "empty_source_diff", "the diff touches no lines"),
        )

    reusable = None if rebuild_binaries else reusable_binaries(case, build_dir, settings)
    if reusable is not None:
        prior_outcomes, image_digest = reusable
        outcomes = list(prior_outcomes)
        unstripped = {
            role: build_dir / f"{role}{UNSTRIPPED_SUFFIX}"
            for role in (BEFORE_BINARY, AFTER_BINARY)
        }
    else:
        try:
            image_digest = pull_image(image)
        except Exception as error:  # noqa: BLE001 - registry availability is external
            detail = f"could not pull {image}: {error}"
            return record((), reason="build_failed", detail=detail), None, _rejection(
                case, "build_failed", detail
            )

        outcomes = []
        unstripped = {}
        for role, revision in (
            (BEFORE_BINARY, case.parent_commit),
            (AFTER_BINARY, case.fix_commit),
        ):
            target = build_dir / f"{role}{UNSTRIPPED_SUFFIX}"
            outcome = build_revision(
                case=case,
                role=role,
                revision=revision,
                destination=target,
                image=image,
                image_digest=image_digest,
                config=settings,
            )
            outcomes.append(outcome)
            if not outcome.ok:
                reason = outcome.reason or "build_failed"
                detail = f"{role} revision {revision}: {outcome.detail}"
                return (
                    record(
                        tuple(outcomes),
                        reason=reason,
                        detail=detail,
                        image_digest=image_digest,
                    ),
                    None,
                    _rejection(case, reason, detail),
                )
            unstripped[role] = target

    # The build asks for no sanitizer, but a project build script can force one
    # anyway. An instrumented binary still compiles, strips, and yields an
    # oracle, so nothing downstream would notice -- while the code the agent
    # analyses is dominated by redzone checks and runtime functions.
    for role, binary in sorted(unstripped.items()):
        try:
            sanitizers = detect_sanitizers(binary)
        except OracleError as error:
            detail = f"{role}: {error}"
            return (
                record(
                    tuple(outcomes),
                    reason="preprocessing_failed",
                    detail=detail,
                    image_digest=image_digest,
                ),
                None,
                _rejection(case, "preprocessing_failed", detail),
            )
        if sanitizers:
            detail = (
                f"{role} binary links the {', '.join(sanitizers)} sanitizer "
                "runtime despite SANITIZER=none; the project build script forces it"
            )
            return (
                record(
                    tuple(outcomes),
                    reason="sanitizer_instrumented",
                    detail=detail,
                    image_digest=image_digest,
                ),
                None,
                _rejection(case, "sanitizer_instrumented", detail),
            )

    try:
        before_oracle = extract_oracle(
            unstripped[BEFORE_BINARY], role="before", changed_lines=before_lines
        )
        after_oracle = extract_oracle(
            unstripped[AFTER_BINARY], role="after", changed_lines=after_lines
        )
    except MappingAmbiguous as error:
        detail = str(error)
        return (
            record(
                tuple(outcomes),
                reason="mapping_ambiguous",
                detail=detail,
                image_digest=image_digest,
            ),
            None,
            _rejection(case, "mapping_ambiguous", detail),
        )
    except OracleError as error:
        detail = str(error)
        return (
            record(
                tuple(outcomes),
                reason="preprocessing_failed",
                detail=detail,
                image_digest=image_digest,
            ),
            None,
            _rejection(case, "preprocessing_failed", detail),
        )

    # The compiler's own DW_AT_language is the authoritative answer to what
    # language the changed code is, and it can disagree with the extension
    # heuristic used at qualification time -- a .h compiled into a C++ unit, for
    # instance. A case that is not C here does not belong in a C benchmark.
    observed = combine((before_oracle.source_language, after_oracle.source_language))
    if observed not in ("c", "unknown"):
        detail = (
            f"the compiled units for the changed files are {observed}, not C "
            f"(before={before_oracle.source_language}, after={after_oracle.source_language})"
        )
        return (
            record(
                tuple(outcomes),
                reason="unsupported_language",
                detail=detail,
                image_digest=image_digest,
            ),
            None,
            _rejection(case, "unsupported_language", detail),
        )

    if before_oracle.text.sha256 == after_oracle.text.sha256:
        detail = "both revisions produced byte-identical .text"
        return (
            record(
                tuple(outcomes),
                reason="binary_unchanged",
                detail=detail,
                image_digest=image_digest,
            ),
            None,
            _rejection(case, "binary_unchanged", detail),
        )

    if not before_oracle.patch_reaches_binary and not after_oracle.patch_reaches_binary:
        detail = (
            "no changed source line maps into the fuzz target on either side; "
            f"unresolved paths: {', '.join(before_oracle.unresolved_paths) or 'none'}"
        )
        return (
            record(
                tuple(outcomes),
                reason="patch_not_in_binary",
                detail=detail,
                image_digest=image_digest,
            ),
            None,
            _rejection(case, "patch_not_in_binary", detail),
        )

    # Ground truth is a set of functions, so a case whose changed ranges fall
    # outside every sized function symbol cannot be scored: every localization
    # and attribution metric would be undefined, and admitting it would enter
    # those undefined values into the aggregate as measured zeros.
    if not (before_oracle.changed_functions or after_oracle.changed_functions):
        detail = (
            "changed instruction ranges lie outside every sized function symbol, "
            "so no affected function can be attributed"
        )
        return (
            record(
                tuple(outcomes),
                reason="mapping_ambiguous",
                detail=detail,
                image_digest=image_digest,
            ),
            None,
            _rejection(case, "mapping_ambiguous", detail),
        )

    strips: dict[str, StripVerification] = {}
    for role, side in ((BEFORE_BINARY, before_oracle), (AFTER_BINARY, after_oracle)):
        stripped = build_dir / role
        try:
            strip_binary(unstripped[role], stripped)
            strips[role] = verify_stripped(stripped, side.text)
        except OracleError as error:
            detail = f"{role}: {error}"
            return (
                record(
                    tuple(outcomes),
                    reason="preprocessing_failed",
                    detail=detail,
                    image_digest=image_digest,
                ),
                None,
                _rejection(case, "preprocessing_failed", detail),
            )
        if not strips[role].ok:
            detail = (
                f"{role} strip verification failed: text_unchanged="
                f"{strips[role].text_unchanged} symbols_removed="
                f"{strips[role].symbol_table_removed} debug_removed="
                f"{strips[role].debug_sections_removed}"
            )
            return (
                record(
                    tuple(outcomes),
                    reason="preprocessing_failed",
                    detail=detail,
                    image_digest=image_digest,
                ),
                None,
                _rejection(case, "preprocessing_failed", detail),
            )

    oracle = CaseOracle(
        case_id=case.case_id,
        fuzz_target=case.fuzz_target,
        parent_commit=case.parent_commit,
        fix_commit=case.fix_commit,
        source_diff_sha256=case.source_diff_sha256,
        changed_source_files=changed_paths,
        before=before_oracle,
        after=after_oracle,
        strip_before=strips[BEFORE_BINARY],
        strip_after=strips[AFTER_BINARY],
    )

    if not keep_unstripped:
        for path in unstripped.values():
            path.unlink(missing_ok=True)

    return (
        record(
            tuple(outcomes),
            ok=True,
            image_digest=image_digest,
            affected=oracle.affected_functions,
        ),
        oracle,
        None,
    )


def write_case_artifacts(
    workspace: BenchmarkWorkspace, record: CaseBuildRecord, oracle: CaseOracle | None
) -> None:
    """Persist the build record and, when the case qualified, its oracle.

    The oracle lives under ``builds/`` and is never copied into a trial
    workspace, so an agent cannot read the answer it is scored against.
    """
    build_dir = workspace.case_build_dir(record.case_id)
    build_dir.mkdir(parents=True, exist_ok=True)
    workspace.case_build_path(record.case_id).write_text(
        record.model_dump_json(indent=2) + "\n", encoding="utf-8"
    )
    oracle_path = workspace.case_oracle_path(record.case_id)
    if oracle is not None:
        oracle_path.write_text(
            oracle.model_dump_json(indent=2) + "\n", encoding="utf-8"
        )
    else:
        # A case that qualified under an earlier revision and is rejected now
        # must not keep its old oracle: later stages treat the presence of one
        # as proof the case is usable, and would score against stale truth.
        oracle_path.unlink(missing_ok=True)


def load_case_oracle(workspace: BenchmarkWorkspace, case_id: str) -> CaseOracle:
    """Read a prepared case's oracle."""
    path = workspace.case_oracle_path(case_id)
    if not path.is_file():
        raise OracleError(f"Oracle not found for {case_id}: {path}")
    return CaseOracle.model_validate_json(path.read_text(encoding="utf-8"))
