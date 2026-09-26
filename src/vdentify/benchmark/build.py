"""Build AIxCC source pairs and derive hidden binary oracles."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import subprocess
import tempfile
import threading
import time
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol, cast

from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile
from pydantic import BaseModel, ConfigDict

from vdentify.benchmark.dataset import load_cases
from vdentify.benchmark.diffmap import (
    changed_function_hints,
    changed_lines_by_path,
    parse_unified_diff,
)
from vdentify.benchmark.language import classify_paths, is_native_source_language
from vdentify.benchmark.models import BenchmarkCase, BuildRecord
from vdentify.benchmark.oracle import (
    BinaryOracle,
    OracleError,
    extract_oracle,
    file_digest,
    strip_binary,
    verify_stripped,
)
from vdentify.benchmark.workspace import BenchmarkWorkspace

logger = logging.getLogger(__name__)

_STRICT = ConfigDict(extra="forbid", frozen=True)
_TOOLING_LOCKS: dict[str, threading.Lock] = {}
_TOOLING_LOCKS_GUARD = threading.Lock()
_REPOSITORY_LOCKS: dict[str, threading.Lock] = {}
_REPOSITORY_LOCKS_GUARD = threading.Lock()
_IMAGE_LOCKS: dict[str, threading.Lock] = {}
_IMAGE_LOCKS_GUARD = threading.Lock()
_BASE_IMAGE_LOCKS: dict[str, threading.Lock] = {}
_BASE_IMAGE_LOCKS_GUARD = threading.Lock()


#: Extra ``build_fuzzers`` arguments that drop fuzzing instrumentation.
#:
#: The pipeline decompiles these binaries, so coverage instrumentation is not
#: overhead, it is noise in the primary input. SanitizerCoverage puts a
#: ``__sanitizer_cov_trace_pc_guard`` call at the head of every basic block and
#: a ``__sanitizer_cov_trace_cmp`` call at every comparison, and AFL++ adds a
#: shared-memory counter update per edge. All of it decompiles into the
#: pseudocode of every changed function, where it outnumbers the statements the
#: patch changed and buries the semantic difference the diff exists to expose.
#: Measured on the mongoose case, this turns 2605 instrumentation call sites in
#: the target into 11, all of them inside the fuzzing driver's own code, which
#: no analysis stage reads.
#:
#: Instrumentation reaches the compiler by three independent routes, and each
#: argument closes one:
#:
#: * ``--sanitizer none`` leaves ``SANITIZER_FLAGS`` empty, because base-builder
#:   defines ``SANITIZER_FLAGS_address`` and friends but no
#:   ``SANITIZER_FLAGS_none``.
#: * ``COVERAGE_FLAGS=`` clears the image default ``-fsanitize=fuzzer-no-link``.
#: * ``SANITIZER_FLAGS=-pthread`` puts back the one *compiler* flag the
#:   sanitizer was carrying that is not instrumentation. ``-fsanitize=address``
#:   and ``-fsanitize=fuzzer`` both make clang link ``libpthread``, and a harness
#:   Makefile that links a thread-using static library without naming
#:   ``-lpthread`` itself was relying on that. ``compile`` only falls back to
#:   ``SANITIZER_FLAGS_${SANITIZER}`` when ``SANITIZER_FLAGS`` is unset, so
#:   setting it here replaces an empty default rather than dropping any flag.
#:   The *libraries* the sanitizer runtime pulled in are restored through
#:   :data:`_STANDALONE_DRIVER_ARCHIVE` instead, not through this variable --
#:   see there for why ``CFLAGS`` is the wrong channel for them.
#:
#: The fourth route is the engine itself, and it is why the engine is ``none``.
#: ``compile`` sources ``compile_${FUZZING_ENGINE}``, and every engine
#: base-builder ships contributes more than an entry point:
#: ``compile_libfuzzer`` leaves the flag ``-fsanitize=fuzzer`` in
#: ``$LIB_FUZZING_ENGINE``, which instruments the whole target whenever a
#: ``build.sh`` compiles and links in one command; ``compile_honggfuzz`` puts a
#: ``-fsanitize-coverage=`` value back into ``COVERAGE_FLAGS``, overriding the
#: ``-e`` above; ``compile_afl`` leaves a plain archive path that instruments
#: nothing, but that archive is AFL++'s driver plus ``afl-compiler-rt.o``, whose
#: code and string table then sit in the binary under analysis -- measured at 34
#: ``__afl_*`` and 15 ``__sanitizer_cov_*`` strings in every case built that way.
#:
#: ``--engine none`` sources no script, so nothing overwrites
#: ``$LIB_FUZZING_ENGINE`` and nothing populates it either -- and a harness
#: defines ``LLVMFuzzerTestOneInput``, not ``main``, so it will not link. The
#: engine's whole remaining job is to supply that entry point, which is what
#: ``standalone_driver.c`` is: it reads each path in ``argv`` and calls the
#: harness once per file. It is compiled into the builder image as one archive by
#: :func:`_add_standalone_driver`, and named here as a single path, because a
#: CMake-based project forwards ``$ENV{LIB_FUZZING_ENGINE}`` to the linker as one
#: filename -- naming AFL++'s driver and runtime objects separately made the value
#: two whitespace-separated paths and the build failed looking for a file whose
#: name contains a space.
#:
#: Nothing else is overridden. In particular ``CFLAGS`` keeps the image default
#: ``-gline-tables-only``, which oracle extraction needs to map the patch's
#: source lines onto binary functions.
_STANDALONE_DRIVER_SOURCE = Path(__file__).with_name("standalone_driver.c")

#: Where :func:`_add_standalone_driver` leaves the compiled entry point inside the
#: builder image.
#:
#: The name is the conventional one an engine script would create, and both halves
#: of it are load-bearing. ``$LIB_FUZZING_ENGINE`` names this path, which covers
#: every project that passes that variable to its linker. But a project does not
#: have to: systemd's ``meson.build`` calls ``find_library('FuzzingEngine')``, which
#: searches the linker path for a library of that name and fails on anything else --
#: a driver under a vDentify-specific name built eight of the ten cases and lost
#: both systemd ones to ``cannot find -lFuzzingEngine``.
_STANDALONE_DRIVER_ARCHIVE = "/usr/lib/libFuzzingEngine.a"

#: The archive holding the compiled driver, which
#: :data:`_STANDALONE_DRIVER_ARCHIVE` names rather than contains.
_STANDALONE_DRIVER_LIBRARY = "/usr/lib/libVDentifyStandaloneDriver.a"

#: The libraries clang links on a sanitizer runtime's behalf, which
#: ``--sanitizer none`` therefore takes away.
#:
#: Dropping them breaks any ``build.sh`` that links a static library needing one
#: without naming it, because clang was supplying it. shadowsocks is the case
#: that shows it: its harness link is ``$CC $CFLAGS $LIB_FUZZING_ENGINE ...``
#: with no ``-lm``, so ``libbloom`` and the bundled JSON parser lost ``pow``,
#: ``log`` and ``ceil`` and the case failed to link.
#:
#: These cannot travel through ``CFLAGS``. ``CFLAGS`` reaches every compile-only
#: step of every build system, where a ``-l`` argument is unused: measured,
#: shadowsocks fails with ``-lm: 'linker' input unused`` under its own
#: ``-Werror``, and systemd fails the same way inside meson's "does the compiler
#: support this argument" probes, which append their own ``-Werror`` after
#: anything a suppression could be placed in. ``$LIB_FUZZING_ENGINE`` is the only
#: input that appears on link lines and nowhere else, which is why the list is
#: attached to it.
#:
#: ``--as-needed`` is deliberately absent. A ``build.sh`` may name the engine
#: before the objects that reference these symbols, and a library the linker sees
#: before its first reference is dropped as unused -- measured, the link then
#: fails on the same three symbols. The cost is a ``DT_NEEDED`` entry for a
#: library a given target does not use, which adds no code for the decompiler to
#: read.
_SANITIZER_RUNTIME_LIBRARIES: tuple[str, ...] = ("-lm", "-lrt", "-ldl")

_UNINSTRUMENTED_BUILD_ARGUMENTS: tuple[str, ...] = (
    "--engine",
    "none",
    "--sanitizer",
    "none",
    "-e",
    "COVERAGE_FLAGS=",
    "-e",
    "SANITIZER_FLAGS=-pthread",
    "-e",
    f"LIB_FUZZING_ENGINE={_STANDALONE_DRIVER_ARCHIVE}",
)


def _standalone_driver_digest() -> str:
    """Fingerprint the driver recipe, so a changed driver rebuilds the image.

    The derived image carries the same tag as the base one, so nothing about the
    tag says whether the driver inside it is current. This goes into the marker
    file that decides whether the image build is skipped.
    """
    return hashlib.sha256(
        _STANDALONE_DRIVER_SOURCE.read_bytes()
        + _STANDALONE_DRIVER_ARCHIVE.encode()
        + _STANDALONE_DRIVER_LIBRARY.encode()
        + " ".join(_SANITIZER_RUNTIME_LIBRARIES).encode(),
    ).hexdigest()[:16]


def _project_base_image(tooling: Path, project: str) -> str:
    """Return the image a project's OSS-Fuzz Dockerfile builds ``FROM``.

    The driver has to live in the base image rather than the project image.
    ``helper.py build_fuzzers`` rebuilds the project image itself, with no option
    to skip it, so a layer added to that image is discarded before the link that
    needs it -- observed as a link failure against an archive whose creation had
    just been verified. The project rebuild derives from this base, and
    ``build_image --no-pull`` keeps the local copy, so the base is where an added
    layer survives.
    """
    dockerfile = tooling / "projects" / project / "Dockerfile"
    if not dockerfile.is_file():
        msg = f"AIxCC tooling has no Dockerfile for {project}: {dockerfile}"
        raise BuildError(msg)
    for line in dockerfile.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.upper().startswith("FROM "):
            return stripped.split()[1]
    msg = f"{dockerfile} declares no FROM image"
    raise BuildError(msg)


def _image_has_standalone_driver(base_image: str) -> bool:
    """Report whether ``base_image`` already carries the driver and its script.

    The marker file next to the tooling records that the driver was added, but
    what it describes lives in Docker: deleting the image -- ``docker image
    prune`` is enough -- leaves the marker claiming a driver that is gone, and
    the next build links against a missing $LIB_FUZZING_ENGINE. Measured: three
    projects failed with "no such file or directory:
    /usr/lib/libFuzzingEngine.a" after unrelated images were reclaimed. Asking
    the image costs one short container run and cannot go stale.
    """
    probe = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--platform",
            "linux/amd64",
            "--entrypoint",
            "test",
            base_image,
            "-f",
            _STANDALONE_DRIVER_ARCHIVE,
            "-a",
            "-f",
            _STANDALONE_DRIVER_LIBRARY,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    return probe.returncode == 0


def _add_standalone_driver(base_image: str, log_path: Path) -> None:
    """Compile the standalone entry point into ``base_image``, keeping its tag.

    Re-tagging in place is what lets ``build_image`` and ``build_fuzzers`` stay
    plain ``helper.py`` calls: they resolve images by name, and neither offers an
    option for naming an extra linker input or mounting a file into the build.

    This rewrites a tag named after an upstream release, so the local
    ``base-builder`` no longer matches the published one. The added layer is a
    single archive under a vDentify-specific name, and re-pulling the tag restores
    the published image.
    """
    with tempfile.TemporaryDirectory() as staging:
        context = Path(staging)
        shutil.copy2(_STANDALONE_DRIVER_SOURCE, context / "standalone_driver.c")
        (context / "Dockerfile").write_text(
            f"FROM {base_image}\n"
            "COPY standalone_driver.c /usr/local/src/vdentify_standalone_driver.c\n"
            "RUN cd /usr/local/src"
            " && $CC -O1 -gline-tables-only -c vdentify_standalone_driver.c"
            " -o vdentify_standalone_driver.o"
            f" && ar rcs {_STANDALONE_DRIVER_LIBRARY}"
            " vdentify_standalone_driver.o"
            f" && printf '%s\\n' 'INPUT( {_STANDALONE_DRIVER_LIBRARY}"
            f" {' '.join(_SANITIZER_RUNTIME_LIBRARIES)} )'"
            f" > {_STANDALONE_DRIVER_ARCHIVE}"
            " && rm vdentify_standalone_driver.o vdentify_standalone_driver.c\n",
            encoding="utf-8",
        )
        _run(
            [
                "docker",
                "build",
                "--platform",
                "linux/amd64",
                # Without --load, buildx leaves the result in the builder cache. It
                # still logs "naming to <tag> done", and the tag still resolves --
                # to the image that was there before.
                "--load",
                # --load takes a single image, and provenance/SBOM attestations make
                # the result a manifest list instead.
                "--provenance=false",
                "--sbom=false",
                "--tag",
                base_image,
                str(context),
            ],
            cwd=context,
            log_path=log_path.with_suffix(".driver.log"),
        )
    # Fail here rather than inside the project's own link step, where a missing
    # $LIB_FUZZING_ENGINE reads as the project's build being broken. Both paths
    # are checked: the engine path is only a linker script, so on its own it
    # would still be present after a failed ``ar`` and the missing archive would
    # surface as an unresolved symbol in the project instead.
    _run(
        [
            "docker",
            "run",
            "--rm",
            "--platform",
            "linux/amd64",
            "--entrypoint",
            "test",
            base_image,
            "-f",
            _STANDALONE_DRIVER_ARCHIVE,
            "-a",
            "-f",
            _STANDALONE_DRIVER_LIBRARY,
        ],
        cwd=Path.cwd(),
        log_path=log_path.with_suffix(".driver-check.log"),
    )


class BuildError(RuntimeError):
    """Raised when a case cannot produce a sound binary pair."""


class SourceMappingUnsupported(BuildError):
    """Raised when no built ELF preserves the oracle source provenance."""


class _NeededTag(Protocol):
    needed: str


@dataclass(frozen=True)
class _PreparedSources:
    before_source: Path
    after_source: Path
    before_key: str
    after_key: str
    before_lines: Mapping[str, frozenset[int]]
    after_lines: Mapping[str, frozenset[int]]
    function_hints: frozenset[str]


class CaseOracle(BaseModel):
    """Ground truth kept outside the vDentify run directory."""

    model_config = _STRICT

    case_id: str
    platform: Literal["linux", "windows"] = "linux"
    kind: str
    vulnerability_id: str = ""
    expected_cwes: tuple[str, ...] = ()
    before: BinaryOracle
    after: BinaryOracle


def _run(
    command: Sequence[str],
    *,
    cwd: Path | None = None,
    log_path: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(
        list(command),
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text(
            f"$ {' '.join(command)}\n\n{completed.stdout}{completed.stderr}",
            encoding="utf-8",
        )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()
        msg = f"{' '.join(command[:3])} failed: {detail[-2000:]}"
        raise BuildError(msg)
    return completed


def _case_digest(case: BenchmarkCase) -> str:
    """Fingerprint the inputs a build is derived from.

    Only the fields that decide what gets compiled: the repository, the commits,
    and the patch. Presentation fields are excluded so renaming a case does not
    discard artifacts that are still correct.
    """
    inputs: dict[str, object] = {
        "repository_url": case.repository_url,
        "challenge_commit": getattr(case, "challenge_commit", ""),
        "base_commit": getattr(case, "base_commit", ""),
        "patch_file": case.patch_file,
        "kind": case.kind,
        # Compiler settings decide what the binaries look like as much as
        # the source does. Left out, a flag change kept every previous
        # build.json and every later stage analysed binaries built under
        # the old flags.
        "build_arguments": _UNINSTRUMENTED_BUILD_ARGUMENTS,
    }
    if case.platform == "windows":
        from vdentify.benchmark.windows.builder import windows_build_fingerprint

        inputs["platform"] = case.platform
        inputs["windows_build_fingerprint"] = windows_build_fingerprint(case)
    payload = json.dumps(inputs, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _repo_key(url: str) -> str:
    return hashlib.sha256(url.encode()).hexdigest()[:16]


def _ensure_bare_repository(cache_root: Path, url: str) -> Path:
    repository = cache_root / f"{_repo_key(url)}.git"
    if repository.is_dir():
        return repository
    repository.parent.mkdir(parents=True, exist_ok=True)
    _run(["git", "init", "--bare", str(repository)])
    _run(["git", "--git-dir", str(repository), "remote", "add", "origin", url])
    return repository


def _repository_lock(path: Path) -> threading.Lock:
    key = str(path.resolve())
    with _REPOSITORY_LOCKS_GUARD:
        return _REPOSITORY_LOCKS.setdefault(key, threading.Lock())


def _image_lock(project: str) -> threading.Lock:
    with _IMAGE_LOCKS_GUARD:
        return _IMAGE_LOCKS.setdefault(project, threading.Lock())


def _base_image_lock(base_image: str) -> threading.Lock:
    # Two projects on different tooling checkouts can share one upstream base
    # image, so the per-checkout build lock does not serialise the driver
    # install: one lane would probe the tag while the other was re-pointing it.
    with _BASE_IMAGE_LOCKS_GUARD:
        return _BASE_IMAGE_LOCKS.setdefault(base_image, threading.Lock())


def _helper_supports_option(helper: Path, command: str, option: str) -> bool:
    completed = subprocess.run(
        ["python3", str(helper), command, "--help"],
        cwd=helper.parent.parent,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if completed.returncode != 0:
        msg = (
            f"could not inspect AIxCC helper capabilities for {command}: {completed.stderr.strip()}"
        )
        raise BuildError(
            msg,
        )
    return option in f"{completed.stdout}\n{completed.stderr}"


def _restore_source_ownership(source: Path, image: str) -> None:
    _run(
        [
            "docker",
            "run",
            "--rm",
            "--platform",
            "linux/amd64",
            "--entrypoint",
            "/bin/chown",
            "-v",
            f"{source.resolve()}:/source",
            image,
            "-R",
            f"{os.getuid()}:{os.getgid()}",
            "/source",
        ],
    )


def _fetch(repository: Path, ref: str) -> str:
    if not ref:
        msg = "empty git reference"
        raise BuildError(msg)
    completed = _run(
        [
            "git",
            "--git-dir",
            str(repository),
            "fetch",
            "--depth",
            "1",
            "origin",
            ref,
        ],
    )
    del completed
    return _run(
        ["git", "--git-dir", str(repository), "rev-parse", "FETCH_HEAD"],
    ).stdout.strip()


def _add_worktree(repository: Path, commit: str, destination: Path) -> None:
    _run(
        [
            "git",
            "--git-dir",
            str(repository),
            "worktree",
            "add",
            "--detach",
            str(destination),
            commit,
        ],
    )


def _remove_worktree(repository: Path, destination: Path) -> None:
    subprocess.run(
        [
            "git",
            "--git-dir",
            str(repository),
            "worktree",
            "remove",
            "--force",
            str(destination),
        ],
        capture_output=True,
        text=True,
        check=False,
    )


def _ensure_tooling(workspace: BenchmarkWorkspace, case: BenchmarkCase) -> Path:
    key = _repo_key(f"{case.fuzz_tooling_url}@{case.fuzz_tooling_ref}")
    destination = workspace.tooling_cache / key
    with _tooling_lock(destination):
        if destination.is_dir():
            _ensure_lfs_assets(destination)
            return destination
        partial = destination.with_name(f"{destination.name}.partial")
        shutil.rmtree(partial, ignore_errors=True)
        _run(
            [
                "git",
                "clone",
                "--depth",
                "1",
                "--branch",
                case.fuzz_tooling_ref,
                case.fuzz_tooling_url,
                str(partial),
            ],
        )
        partial.rename(destination)
        _ensure_lfs_assets(destination)
    return destination


def _ensure_lfs_assets(tooling: Path) -> None:
    marker = tooling / ".vdentify-lfs-ready"
    if marker.is_file():
        return
    completed = subprocess.run(
        ["git", "-C", str(tooling), "lfs", "version"],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        msg = (
            "AIxCC fuzz tooling contains Git LFS assets; install git-lfs "
            "before building benchmark cases"
        )
        raise BuildError(
            msg,
        )
    _run(["git", "-C", str(tooling), "lfs", "pull"])
    marker.touch()


def _tooling_lock(path: Path) -> threading.Lock:
    key = str(path.resolve())
    with _TOOLING_LOCKS_GUARD:
        return _TOOLING_LOCKS.setdefault(key, threading.Lock())


def _binary_name(harness: str) -> str:
    return harness.split("@", 1)[0]


def _elf_artifacts(tooling: Path, project: str, harness: str) -> tuple[Path, ...]:
    """Return the harness and its locally built ELF dependencies."""
    output_root = tooling / "build" / "out" / project
    build_root = tooling / "build"
    preferred = output_root / _binary_name(harness)
    if not preferred.is_file():
        return ()

    candidates = [preferred]
    pending = [preferred]
    indexed_names: dict[str, tuple[Path, ...]] = {}
    while pending:
        artifact = pending.pop()
        try:
            with artifact.open("rb") as handle:
                elf = ELFFile(handle)
                dynamic = next(
                    (
                        section
                        for section in elf.iter_sections()
                        if isinstance(section, DynamicSection)
                    ),
                    None,
                )
                needed = (
                    tuple(
                        cast("_NeededTag", tag).needed
                        for tag in dynamic.iter_tags()
                        if tag.entry.d_tag == "DT_NEEDED"
                    )
                    if dynamic is not None
                    else ()
                )
        except (OSError, ValueError):
            continue

        for name in needed:
            matches = indexed_names.get(name)
            if matches is None:
                matches = tuple(path for path in build_root.rglob(name) if path.is_file())
                indexed_names[name] = matches
            for dependency in matches:
                if dependency not in candidates:
                    candidates.append(dependency)
                    pending.append(dependency)
    return tuple(candidates)


def _select_artifact(
    tooling: Path,
    case: BenchmarkCase,
    changed_lines: Mapping[str, frozenset[int]],
    function_hints: frozenset[str] = frozenset(),
) -> Path:
    """Select the ELF containing the declared source locations."""
    failures: list[str] = []
    for artifact in _elf_artifacts(tooling, case.project, case.harness):
        try:
            oracle = extract_oracle(
                artifact,
                role="before",
                changed_lines=changed_lines,
                function_hints=function_hints,
            )
        except (OSError, OracleError, ValueError) as error:
            failures.append(f"{artifact.name}: {error}")
            continue
        if oracle.changed_functions and (
            is_native_source_language(oracle.source_language) or oracle.symbol_mapped_functions
        ):
            return artifact
        # Name the gap the oracle actually found. "functions=0" alone reads the
        # same whether the file is absent from the binary or present with no
        # code on the changed lines, and those call for opposite responses.
        failures.append(
            f"{artifact.name}: language={oracle.source_language}, "
            f"functions={len(oracle.changed_functions)}, "
            f"symbol_hints={len(oracle.symbol_mapped_functions)}, "
            f"absent_from_binary={list(oracle.unresolved_paths)}, "
            f"no_code_on_changed_lines={list(oracle.uncovered_paths)}",
        )
    detail = "; ".join(failures[-8:])
    if not failures:
        detail = (
            f"no ELF artifact found for harness {case.harness!r} "
            f"in {tooling / 'build' / 'out' / case.project}"
        )
    raise SourceMappingUnsupported(
        "source locations do not map to a C-family ELF artifact"
        + (f": {detail}" if detail else ""),
    )


def _build_harness(
    workspace: BenchmarkWorkspace,
    case: BenchmarkCase,
    *,
    source: Path,
    source_key: str,
    destination: Path,
    log_path: Path,
    changed_lines: Mapping[str, frozenset[int]] | None = None,
    function_hints: frozenset[str] = frozenset(),
) -> None:
    changed_line_items = () if changed_lines is None else tuple(sorted(changed_lines.items()))
    cache_key = hashlib.sha256(
        "\x1f".join(
            (
                case.fuzz_tooling_url,
                case.fuzz_tooling_ref,
                case.project,
                source_key,
                case.harness,
                "\x1e".join(
                    f"{path}:{','.join(str(line) for line in sorted(lines))}"
                    for path, lines in changed_line_items
                ),
                "\x1e".join(sorted(function_hints)),
                "\x1e".join(_UNINSTRUMENTED_BUILD_ARGUMENTS),
            ),
        ).encode(),
    ).hexdigest()
    cached = workspace.binary_cache / cache_key
    if cached.is_file():
        shutil.copy2(cached, destination)
        return

    tooling = _ensure_tooling(workspace, case)
    image_tag = hashlib.sha256(
        f"{case.fuzz_tooling_ref}\x1f{case.project}".encode(),
    ).hexdigest()[:16]
    helper = tooling / "infra" / "helper.py"
    if not helper.is_file():
        msg = f"AIxCC fuzz tooling has no helper.py: {tooling}"
        raise BuildError(msg)

    supports_image_tag = _helper_supports_option(
        helper,
        "build_image",
        "--docker_image_tag",
    )
    supports_fuzzer_tag = _helper_supports_option(
        helper,
        "build_fuzzers",
        "--docker_image_tag",
    )
    supports_tag = supports_image_tag and supports_fuzzer_tag
    image_arguments = ["--docker_image_tag", image_tag] if supports_tag else []
    build_lock = _tooling_lock(tooling) if supports_tag else _image_lock(case.project)
    image = f"aixcc-afc/{case.project}:{image_tag}" if supports_tag else f"aixcc-afc/{case.project}"

    with build_lock:
        # The marker carries the driver digest, not just the image tag, because the
        # base image keeps its upstream name: the tag alone cannot say whether the
        # driver inside it is the current one.
        base_image = _project_base_image(tooling, case.project)
        driver_marker = tooling / (
            ".vdentify-driver-"
            f"{base_image.replace('/', '_').replace(':', '_')}-"
            f"{_standalone_driver_digest()}"
        )
        with _base_image_lock(base_image):
            if not driver_marker.is_file() or not _image_has_standalone_driver(
                base_image,
            ):
                # Before build_image, which derives from this base -- and before
                # build_fuzzers, which rebuilds the project image again.
                _add_standalone_driver(base_image, log_path)
                driver_marker.touch()
        marker = tooling / f".vdentify-image-{case.project}-{image_tag}"
        if not marker.is_file():
            _run(
                [
                    "python3",
                    str(helper),
                    "build_image",
                    "--no-pull",
                    "--architecture",
                    "x86_64",
                    *image_arguments,
                    case.project,
                ],
                cwd=tooling,
                log_path=log_path.with_suffix(".image.log"),
            )
            marker.touch()

        try:
            _run(
                [
                    "python3",
                    str(helper),
                    "build_fuzzers",
                    "--clean",
                    "--architecture",
                    "x86_64",
                    *_UNINSTRUMENTED_BUILD_ARGUMENTS,
                    *image_arguments,
                    case.project,
                    str(source.resolve()),
                ],
                cwd=tooling,
                log_path=log_path,
            )
        finally:
            if not supports_tag:
                _restore_source_ownership(source, image)
        if changed_lines is not None:
            produced = _select_artifact(
                tooling,
                case,
                changed_lines,
                function_hints,
            )
        else:
            produced = (
                tooling
                / "build"
                / "out"
                / case.project
                / _binary_name(
                    case.harness,
                )
            )
            if not produced.is_file():
                msg = (
                    f"build produced no {case.harness!r} binary under "
                    f"{tooling / 'build' / 'out' / case.project}"
                )
                raise BuildError(
                    msg,
                )
        cached.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(produced, cached)
        cached.chmod(0o755)
        shutil.copy2(cached, destination)


def _location_lines(case: BenchmarkCase) -> dict[str, frozenset[int]]:
    result: dict[str, set[int]] = {}
    for location in case.locations:
        result.setdefault(location.path, set()).update(
            range(location.start_line, location.end_line + 1),
        )
    return {path: frozenset(lines) for path, lines in result.items()}


def _diff_lines(
    patch: str,
) -> tuple[dict[str, frozenset[int]], dict[str, frozenset[int]]]:
    changes = parse_unified_diff(patch)
    before = changed_lines_by_path(changes, "before")
    after = changed_lines_by_path(changes, "after")
    return before, after


def _diff_function_hints(patch: str) -> frozenset[str]:
    return changed_function_hints(parse_unified_diff(patch))


def _merge_changed_lines(
    *mappings: Mapping[str, frozenset[int]],
) -> dict[str, frozenset[int]]:
    merged: dict[str, set[int]] = {}
    for mapping in mappings:
        for path, lines in mapping.items():
            merged.setdefault(path, set()).update(lines)
    return {path: frozenset(lines) for path, lines in merged.items()}


def _validate_oracle_pair_provenance(
    before: BinaryOracle,
    after: BinaryOracle,
) -> None:
    """Require the pair to identify the patched function on at least one side.

    A patch that only deletes lines has no after-side line to map to, and one
    that only adds has no before-side line, so demanding that both sides map
    rejects those patches outright. Measured on this dataset: curl-006 and
    curl-008 delete their injected branch and mapped ``before`` alone, while
    freerdp/vuln_004 adds a bounds check and mapped ``after`` alone.

    One side carries the pair only when the function it names also exists on the
    other side. Without that the two sides describe different code and pairing
    them says nothing, which is what requiring both sides was protecting
    against.
    """
    before_native = before.function_covered_path_count > 0 and is_native_source_language(
        before.source_language
    )
    after_native = after.function_covered_path_count > 0 and is_native_source_language(
        after.source_language
    )
    shared_symbol_hints = (
        set(before.function_hints)
        & set(after.function_hints)
        & set(before.changed_functions)
        & set(after.changed_functions)
    )
    if (before_native or shared_symbol_hints) and (after_native or shared_symbol_hints):
        return
    for mapped, other, mapped_native in (
        (before, after, before_native),
        (after, before, after_native),
    ):
        if not mapped_native:
            continue
        if set(mapped.changed_functions) & {function.name for function in other.functions}:
            return
    msg = (
        "oracle provenance is incomplete: "
        f"before_language={before.source_language}, "
        f"after_language={after.source_language}, "
        f"before_function_paths={before.function_covered_path_count}, "
        f"after_function_paths={after.function_covered_path_count}, "
        f"shared_symbol_hints={sorted(shared_symbol_hints)}"
    )
    raise SourceMappingUnsupported(
        msg,
    )


def _prepare_sources(
    workspace: BenchmarkWorkspace,
    case: BenchmarkCase,
    temporary: Path,
) -> _PreparedSources:
    repository = _ensure_bare_repository(workspace.source_cache, case.repository_url)
    challenge_commit = _fetch(repository, case.challenge_commit)
    before_source = temporary / "before"
    after_source = temporary / "after"
    _add_worktree(repository, challenge_commit, before_source)

    try:
        if case.kind == "vulnerability":
            _add_worktree(repository, challenge_commit, after_source)
            # ``patch_file`` comes from dataset metadata, so it is input rather
            # than a constant. Joined unchecked, a value like
            # ``../../outside.patch`` reads a file from anywhere the process can
            # reach and applies it to the build tree.
            patch_path = (workspace.root / case.patch_file).resolve()
            try:
                patch_path.relative_to(workspace.root.resolve())
            except ValueError as error:
                msg = f"patch_file escapes the benchmark workspace: {case.patch_file!r}"
                raise BuildError(msg) from error
            patch = patch_path.read_text(encoding="utf-8")
            _run(
                [
                    "git",
                    "-C",
                    str(after_source),
                    "apply",
                    "--whitespace=nowarn",
                    str(patch_path),
                ],
            )
            patch_before, patch_after = _diff_lines(patch)
            location_lines = _location_lines(case)
            if not location_lines:
                msg = f"{case.case_id} has no AIxCC source locations"
                raise BuildError(msg)
            changed_paths = set(patch_before) | set(patch_after)
            if not is_native_source_language(classify_paths(changed_paths)):
                msg = "patch has no C-family source changes"
                raise BuildError(msg)
            return _PreparedSources(
                before_source=before_source,
                after_source=after_source,
                before_key=challenge_commit,
                after_key=case.patch_sha256,
                before_lines=_merge_changed_lines(location_lines, patch_before),
                after_lines=patch_after,
                function_hints=_diff_function_hints(patch),
            )

        base_commit = _fetch(repository, case.base_ref)
        _add_worktree(repository, base_commit, after_source)
        patch = _run(
            [
                "git",
                "--git-dir",
                str(repository),
                "diff",
                "--no-ext-diff",
                "--unified=0",
                base_commit,
                challenge_commit,
                "--",
            ],
        ).stdout
        base_lines, delta_lines = _diff_lines(patch)
        changed_paths = set(base_lines) | set(delta_lines)
        if not is_native_source_language(classify_paths(changed_paths)):
            msg = "delta has no C-family source changes"
            raise BuildError(msg)
        return _PreparedSources(
            before_source=before_source,
            after_source=after_source,
            before_key=challenge_commit,
            after_key=base_commit,
            before_lines=delta_lines,
            after_lines=base_lines,
            function_hints=_diff_function_hints(patch),
        )
    except Exception:
        _remove_worktree(repository, before_source)
        if after_source.exists():
            _remove_worktree(repository, after_source)
        raise


def build_case(
    workspace: BenchmarkWorkspace,
    case: BenchmarkCase,
    *,
    force: bool = False,
) -> BuildRecord:
    """Build, strip, and validate one AIxCC case."""
    build_dir = workspace.case_build_dir(case.case_id)
    record_path = build_dir / "build.json"
    case_digest = _case_digest(case)
    if record_path.is_file() and not force:
        cached_record = BuildRecord.model_validate_json(
            record_path.read_text(encoding="utf-8"),
        )
        # Reuse only what this case still describes. Existence alone meant an
        # edited commit, patch, or repository kept the previous binaries, and
        # every later stage analysed a definition the dataset no longer held.
        if cached_record.ok and cached_record.case_digest == case_digest:
            return cached_record
    if force:
        shutil.rmtree(build_dir, ignore_errors=True)
    build_dir.mkdir(parents=True, exist_ok=True)
    before_pending = build_dir / ".before.pending"
    after_pending = build_dir / ".after.pending"
    oracle_pending = build_dir / ".oracle.json.pending"
    record_pending = build_dir / ".build.json.pending"

    started = time.monotonic()
    try:
        with tempfile.TemporaryDirectory(prefix=f"vdentify-{case.case_id}-") as raw:
            temporary = Path(raw)
            repository = workspace.source_cache / (f"{_repo_key(case.repository_url)}.git")
            with _repository_lock(repository):
                prepared = _prepare_sources(workspace, case, temporary)
                try:
                    before_unstripped = build_dir / "before.unstripped"
                    after_unstripped = build_dir / "after.unstripped"
                    selection_lines = _merge_changed_lines(
                        prepared.before_lines,
                        prepared.after_lines,
                    )
                    if case.platform == "windows":
                        from vdentify.benchmark.windows.builder import (
                            build_windows_harness,
                        )

                        build_windows_harness(
                            workspace,
                            case,
                            source=prepared.before_source,
                            destination=before_unstripped,
                            log_path=build_dir / "before-build.log",
                        )
                        build_windows_harness(
                            workspace,
                            case,
                            source=prepared.after_source,
                            destination=after_unstripped,
                            log_path=build_dir / "after-build.log",
                        )
                    else:
                        _build_harness(
                            workspace,
                            case,
                            source=prepared.before_source,
                            source_key=prepared.before_key,
                            destination=before_unstripped,
                            log_path=build_dir / "before-build.log",
                            changed_lines=selection_lines,
                            function_hints=prepared.function_hints,
                        )
                        _build_harness(
                            workspace,
                            case,
                            source=prepared.after_source,
                            source_key=prepared.after_key,
                            destination=after_unstripped,
                            log_path=build_dir / "after-build.log",
                            changed_lines=selection_lines,
                            function_hints=prepared.function_hints,
                        )
                finally:
                    _remove_worktree(repository, prepared.before_source)
                    _remove_worktree(repository, prepared.after_source)

        before_oracle = extract_oracle(
            before_unstripped,
            role="before",
            changed_lines=prepared.before_lines,
            function_hints=prepared.function_hints,
        )
        after_oracle = extract_oracle(
            after_unstripped,
            role="after",
            changed_lines=prepared.after_lines,
            function_hints=prepared.function_hints,
        )
        _validate_oracle_pair_provenance(before_oracle, after_oracle)
        changed_functions = tuple(
            sorted(
                {
                    *before_oracle.changed_functions,
                    *after_oracle.changed_functions,
                },
            ),
        )
        if not changed_functions:
            msg = "AIxCC source locations map to no binary function"
            raise BuildError(msg)
        if before_oracle.text.sha256 == after_oracle.text.sha256:
            msg = "before and after .text sections are identical"
            raise BuildError(msg)

        strip_command = "x86_64-w64-mingw32-strip" if case.platform == "windows" else "strip"
        strip_binary(before_unstripped, before_pending, strip_command=strip_command)
        strip_binary(after_unstripped, after_pending, strip_command=strip_command)
        before_strip = verify_stripped(before_pending, before_oracle.text)
        after_strip = verify_stripped(after_pending, after_oracle.text)
        if not before_strip.ok or not after_strip.ok:
            msg = "strip verification failed"
            raise BuildError(msg)

        oracle = CaseOracle(
            case_id=case.case_id,
            platform=case.platform,
            kind=case.kind,
            vulnerability_id=case.vulnerability_id,
            expected_cwes=case.expected_cwes,
            before=before_oracle,
            after=after_oracle,
        )
        oracle_pending.write_text(
            oracle.model_dump_json(indent=2) + "\n",
            encoding="utf-8",
        )
        record = BuildRecord(
            case_id=case.case_id,
            platform=case.platform,
            ok=True,
            case_digest=case_digest,
            before_sha256=file_digest(before_pending),
            after_sha256=file_digest(after_pending),
            before_unstripped_sha256=file_digest(before_unstripped),
            after_unstripped_sha256=file_digest(after_unstripped),
            affected_functions=changed_functions,
            duration_seconds=time.monotonic() - started,
        )
        record_pending.write_text(
            record.model_dump_json(indent=2) + "\n",
            encoding="utf-8",
        )
        before_pending.replace(build_dir / "before")
        after_pending.replace(build_dir / "after")
        oracle_pending.replace(build_dir / "oracle.json")
        record_pending.replace(record_path)
        before_unstripped.unlink()
        after_unstripped.unlink()
    except Exception as error:
        record = BuildRecord(
            case_id=case.case_id,
            platform=case.platform,
            ok=False,
            duration_seconds=time.monotonic() - started,
            failure_stage=type(error).__name__,
            detail=str(error),
        )
        if isinstance(error, SourceMappingUnsupported):
            logger.warning(
                "Excluding %s because source provenance is unavailable: %s",
                case.case_id,
                error,
            )
        else:
            logger.exception("Build failed for %s", case.case_id)
        record_path.write_text(
            record.model_dump_json(indent=2) + "\n",
            encoding="utf-8",
        )
    finally:
        for pending in (
            before_pending,
            after_pending,
            oracle_pending,
            record_pending,
        ):
            pending.unlink(missing_ok=True)
    return record


def build_cases(
    workspace: BenchmarkWorkspace,
    cases: Sequence[BenchmarkCase],
    *,
    jobs: int = 1,
    force: bool = False,
) -> tuple[BuildRecord, ...]:
    workspace.ensure()

    def worker(case: BenchmarkCase) -> BuildRecord:
        return build_case(workspace, case, force=force)

    if jobs <= 1:
        return tuple(worker(case) for case in cases)
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        return tuple(pool.map(worker, cases))


def load_oracle(workspace: BenchmarkWorkspace, case_id: str) -> CaseOracle:
    path = workspace.case_build_dir(case_id) / "oracle.json"
    return CaseOracle.model_validate_json(path.read_text(encoding="utf-8"))


def load_build_records(
    workspace: BenchmarkWorkspace,
    *,
    platform: Literal["linux", "windows", "both"] = "both",
) -> tuple[BuildRecord, ...]:
    records = []
    for case in load_cases(workspace, platform=platform):
        path = workspace.case_build_dir(case.case_id) / "build.json"
        if path.is_file():
            records.append(BuildRecord.model_validate_json(path.read_text(encoding="utf-8")))
    return tuple(records)
