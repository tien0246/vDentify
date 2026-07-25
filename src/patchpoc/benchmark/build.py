"""Two-revision builds inside the ARVO reproduction container.

Both sides of a case are built from one image with one configuration, so the
only difference between the two binaries is the patch itself. The configuration
is clang, ``-O2 -g``, no sanitizer, and the standalone fuzzing engine, which
keeps the binary close to a release build and free of instrumentation an analysis
would otherwise have to see through.

Three properties of the OSS-Fuzz ``compile`` contract shape this module, all
confirmed against real ARVO images rather than assumed:

* With ``FUZZING_ENGINE=none``, ``compile`` builds no engine at all and still
  links ``$LIB_FUZZING_ENGINE``, which does not exist in the image. The engine
  archive is therefore assembled here from the image's own
  ``StandaloneFuzzTargetMain.c``, at the baked-in path, so that a ``build.sh``
  hard-coding ``-lFuzzingEngine`` also resolves.
* ``compile`` overwrites ``CXXFLAGS`` with ``$CFLAGS $CXXFLAGS_EXTRA``. Passing
  ``CXXFLAGS`` has no effect; the optimization and debug level must come from
  ``CFLAGS``.
* ``FUZZING_LANGUAGE`` is mandatory in recent images and ignored by older ones,
  so it is always set.

A project whose ``build.sh`` refuses ``SANITIZER=none`` fails the build. That is
a real dataset limitation, recorded as ``build_failed`` rather than worked around
per project.
"""

from __future__ import annotations

import logging
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from patchpoc.benchmark.models import BenchmarkCase, Language, RejectionReason

logger = logging.getLogger(__name__)

_STRICT = ConfigDict(extra="forbid", strict=True, frozen=True)

ARVO_IMAGE_PREFIX = "n132/arvo"
ARVO_IMAGE_SUFFIX = "fix"

# ``-pthread`` is required, not cosmetic. OSS-Fuzz's real engine archives are
# linked by ``compile_<engine>``, which supplies the threading libraries the C++
# runtime needs; a hand-assembled standalone archive records no such dependency,
# so a static libc++ fails to resolve ``pthread_getspecific`` at the final link.
# ``-pthread`` is a driver flag valid at both compile and link time, so it reaches
# the link wherever the project passes its flags through.
BUILD_CFLAGS = "-O2 -g -pthread"
BUILD_TIMEOUT_SECONDS = 5400
PULL_TIMEOUT_SECONDS = 3600

# Exit codes the in-container script uses to distinguish its own preconditions
# from a genuine compile failure.
EXIT_NO_REPOSITORY = 3
EXIT_NO_TARGET = 4
EXIT_NO_ENGINE_SOURCE = 5

# libFuzzer-only entry points that some targets reference from a custom mutator.
# The benchmark never fuzzes, so a linkable definition is all that is required.
_ENGINE_STUBS = """
#include <stddef.h>
size_t LLVMFuzzerMutate(unsigned char *data, size_t size, size_t max_size) {
    (void)data; (void)max_size;
    return size;
}
"""

# Built once per container run. `set -u` is deliberately not used: the image's
# own scripts reference unset variables.
_BUILD_SCRIPT = r"""
set -e

REVISION="$1"
FUZZ_TARGET="$2"

# A private or moved submodule would otherwise make git wait for credentials
# forever, stalling an unattended run instead of failing the case.
export GIT_TERMINAL_PROMPT=0
export GIT_ASKPASS=/bin/true
export GIT_SSH_COMMAND="ssh -o BatchMode=yes -o StrictHostKeyChecking=no"

ENGINE_SOURCE=/src/libfuzzer/standalone/StandaloneFuzzTargetMain.c
if [ ! -f "$ENGINE_SOURCE" ]; then
    echo "PATCHPOC_ERROR: standalone engine source missing at $ENGINE_SOURCE" >&2
    exit 5
fi

# Locate the checkout holding this revision by asking each repository, so no
# project name, directory name, or path layout is assumed.
SRCDIR=""
for candidate in /src/*/; do
    if [ -e "$candidate/.git" ] && \
       git -C "$candidate" cat-file -e "${REVISION}^{commit}" 2>/dev/null; then
        SRCDIR="$candidate"
        break
    fi
done
if [ -z "$SRCDIR" ]; then
    echo "PATCHPOC_ERROR: no repository under /src contains $REVISION" >&2
    exit 3
fi
echo "PATCHPOC_SRCDIR=$SRCDIR"

git -C "$SRCDIR" checkout --quiet --force "$REVISION"
timeout 900 git -C "$SRCDIR" submodule update --init --recursive --quiet 2>/dev/null || \
    echo "PATCHPOC_NOTE: submodule update skipped" >&2

# Assemble the standalone engine at the path compile links unconditionally.
"${CC:-clang}" -O2 -g -c "$ENGINE_SOURCE" -o /tmp/patchpoc_engine_main.o
cat > /tmp/patchpoc_engine_stubs.c <<'PATCHPOC_STUBS'
__PATCHPOC_STUBS__
PATCHPOC_STUBS
"${CC:-clang}" -O2 -g -c /tmp/patchpoc_engine_stubs.c -o /tmp/patchpoc_engine_stubs.o
mkdir -p "$(dirname "${LIB_FUZZING_ENGINE:-/usr/lib/libFuzzingEngine.a}")"
ar rcs "${LIB_FUZZING_ENGINE:-/usr/lib/libFuzzingEngine.a}" \
    /tmp/patchpoc_engine_main.o /tmp/patchpoc_engine_stubs.o

compile

if [ ! -f "$OUT/$FUZZ_TARGET" ]; then
    echo "PATCHPOC_ERROR: $OUT/$FUZZ_TARGET was not produced" >&2
    ls -1 "$OUT" >&2 || true
    exit 4
fi
cp "$OUT/$FUZZ_TARGET" /patchpoc-binary
echo "PATCHPOC_BUILD_OK"
"""


class BuildError(RuntimeError):
    """Raised when the build harness itself cannot run."""


class BuildOutcome(BaseModel):
    """Result of building one side of one case."""

    model_config = _STRICT

    role: str = Field(pattern=r"^(before|after)$")
    revision: str = Field(min_length=1)
    ok: bool
    image: str = Field(min_length=1)
    image_digest: str = Field(default="")
    binary_sha256: str = Field(default="")
    source_dir: str = Field(default="", description="Checkout used inside the container")
    reason: RejectionReason | None = None
    detail: str = Field(default="")
    log_tail: str = Field(default="")
    duration_seconds: float = Field(default=0.0, ge=0.0)


@dataclass(frozen=True)
class BuildConfig:
    """The single build configuration applied to both revisions of every case."""

    cflags: str = BUILD_CFLAGS
    sanitizer: str = "none"
    fuzzing_engine: str = "none"
    architecture: str = "x86_64"
    image_suffix: str = ARVO_IMAGE_SUFFIX
    timeout_seconds: int = BUILD_TIMEOUT_SECONDS

    def environment(self, language: Language) -> dict[str, str]:
        """Environment overrides handed to ``compile``.

        ``CXXFLAGS`` is absent on purpose: ``compile`` derives it from ``CFLAGS``
        and would discard anything passed here.
        """
        return {
            "SANITIZER": self.sanitizer,
            "FUZZING_ENGINE": self.fuzzing_engine,
            "FUZZING_LANGUAGE": "c++" if language == "c++" else "c",
            "ARCHITECTURE": self.architecture,
            "CFLAGS": self.cflags,
        }

    def fingerprint(self) -> dict[str, str]:
        """Configuration identity recorded alongside every built binary."""
        return {
            "cflags": self.cflags,
            "sanitizer": self.sanitizer,
            "fuzzing_engine": self.fuzzing_engine,
            "architecture": self.architecture,
            "image_suffix": self.image_suffix,
        }


def image_for_case(case: BenchmarkCase, config: BuildConfig | None = None) -> str:
    """Container image for a case.

    A multi-label case merges several ARVO records; the lowest record id is used
    so the chosen image is a deterministic function of the case.
    """
    suffix = (config or BuildConfig()).image_suffix
    return f"{ARVO_IMAGE_PREFIX}:{min(case.arvo_local_ids)}-{suffix}"


def build_script() -> str:
    """The in-container build script with its stub source inlined."""
    return _BUILD_SCRIPT.replace("__PATCHPOC_STUBS__", _ENGINE_STUBS.strip())


def docker_command(
    image: str,
    revision: str,
    fuzz_target: str,
    language: Language,
    export_dir: Path,
    config: BuildConfig,
    container_name: str = "",
) -> list[str]:
    """Assemble the ``docker run`` invocation for one revision.

    ``container_name`` lets the caller stop the container if the client is
    killed by a timeout. ``--rm`` only reaps a container that stops, and a
    timeout kills the client rather than the container, so without a name the
    build would keep running on the daemon side unreachable.
    """
    command = [
        "docker",
        "run",
        "--rm",
        "--platform",
        "linux/amd64",
        "-v",
        f"{export_dir.resolve()}:/patchpoc-out",
        "--entrypoint",
        "/bin/bash",
    ]
    if container_name:
        command.extend(["--name", container_name])
    for name, value in sorted(config.environment(language).items()):
        command.extend(["-e", f"{name}={value}"])
    command.extend(
        [
            image,
            "-c",
            f"{build_script()}\ncp /patchpoc-binary /patchpoc-out/binary\n",
            "patchpoc-build",
            revision,
            fuzz_target,
        ]
    )
    return command


def pull_image(image: str, *, timeout: int = PULL_TIMEOUT_SECONDS) -> str:
    """Pull an image and return its resolved digest."""
    pull = subprocess.run(
        ["docker", "pull", "--platform", "linux/amd64", "--quiet", image],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if pull.returncode != 0:
        raise BuildError(f"docker pull {image} failed: {pull.stderr.strip()}")

    from patchpoc.benchmark.provenance import docker_image_digest

    return docker_image_digest(image)


def stop_container(name: str) -> None:
    """Stop a named build container, if it is still running.

    A ``docker run`` client killed by a timeout leaves the container compiling
    on the daemon side. Over a long build that would accumulate containers each
    burning a core and filling disk.
    """
    removal = subprocess.run(
        ["docker", "rm", "--force", name],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    if removal.returncode == 0:
        logger.warning("Stopped timed-out build container %s", name)


def remove_image(image: str) -> None:
    """Delete a local image; ARVO images are large and accumulate quickly."""
    removal = subprocess.run(
        ["docker", "image", "rm", "--force", image],
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    if removal.returncode != 0:
        logger.debug("Could not remove image %s: %s", image, removal.stderr.strip())


def _classify(exit_code: int, stderr: str) -> tuple[RejectionReason, str]:
    """Map an in-container exit code to a rejection reason."""
    if exit_code == EXIT_NO_REPOSITORY:
        return "unknown_commit", "No repository in the image contains the revision"
    if exit_code == EXIT_NO_TARGET:
        return "build_failed", "compile succeeded but the fuzz target was not produced"
    if exit_code == EXIT_NO_ENGINE_SOURCE:
        return "build_failed", "The image carries no standalone fuzzing engine source"
    return "build_failed", f"compile exited {exit_code}"


def _source_dir(stdout: str) -> str:
    for line in stdout.splitlines():
        if line.startswith("PATCHPOC_SRCDIR="):
            return line.split("=", 1)[1].strip()
    return ""


def build_revision(
    *,
    case: BenchmarkCase,
    role: str,
    revision: str,
    destination: Path,
    image: str,
    image_digest: str = "",
    config: BuildConfig | None = None,
    log_tail_lines: int = 60,
) -> BuildOutcome:
    """Build one revision of a case and copy the unstripped binary out."""
    if role not in ("before", "after"):
        raise ValueError(f"role must be before or after, got {role!r}")
    if not revision:
        raise BuildError(f"{case.case_id} has no {role} revision to build")

    settings = config or BuildConfig()
    destination.parent.mkdir(parents=True, exist_ok=True)

    import time

    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="patchpoc-build-") as staging:
        export_dir = Path(staging)
        export_dir.chmod(0o777)
        container_name = f"patchpoc-build-{case.case_id}-{role}"
        command = docker_command(
            image,
            revision,
            case.fuzz_target,
            case.language,
            export_dir,
            settings,
            container_name,
        )
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=settings.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            stop_container(container_name)
            return BuildOutcome(
                role=role,
                revision=revision,
                ok=False,
                image=image,
                image_digest=image_digest,
                reason="build_failed",
                detail=f"build exceeded {settings.timeout_seconds}s",
                duration_seconds=time.monotonic() - started,
            )

        duration = time.monotonic() - started
        log_tail = "\n".join(
            (completed.stdout + completed.stderr).splitlines()[-log_tail_lines:]
        )

        if completed.returncode != 0:
            reason, detail = _classify(completed.returncode, completed.stderr)
            return BuildOutcome(
                role=role,
                revision=revision,
                ok=False,
                image=image,
                image_digest=image_digest,
                source_dir=_source_dir(completed.stdout),
                reason=reason,
                detail=detail,
                log_tail=log_tail,
                duration_seconds=duration,
            )

        produced = export_dir / "binary"
        if not produced.is_file():
            return BuildOutcome(
                role=role,
                revision=revision,
                ok=False,
                image=image,
                image_digest=image_digest,
                reason="build_failed",
                detail="the container did not export a binary",
                log_tail=log_tail,
                duration_seconds=duration,
            )

        shutil.copy2(produced, destination)
        destination.chmod(0o755)

    from patchpoc.benchmark.oracle import file_digest

    return BuildOutcome(
        role=role,
        revision=revision,
        ok=True,
        image=image,
        image_digest=image_digest,
        binary_sha256=file_digest(destination),
        source_dir=_source_dir(completed.stdout),
        log_tail=log_tail,
        duration_seconds=duration,
    )
