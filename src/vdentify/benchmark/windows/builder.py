"""Build selected AIxCC harnesses as Windows PE binaries with MinGW-w64."""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path

from vdentify.benchmark.models import BenchmarkCase
from vdentify.benchmark.workspace import BenchmarkWorkspace

_CC = "x86_64-w64-mingw32-gcc"
_FUZZ_DRIVER = Path(__file__).resolve().parents[1] / "standalone_driver.c"
_STRNDUP_SHIM = Path(__file__).resolve().parent / "compat" / "strndup.h"


class WindowsBuildError(RuntimeError):
    """Raised when a Windows cross-build cannot produce its harness."""


def _run(
    command: list[str],
    *,
    cwd: Path | None,
    log_path: Path,
) -> None:
    try:
        result = subprocess.run(
            command,
            cwd=cwd,
            capture_output=True,
            text=True,
            errors="replace",
            check=False,
        )
    except OSError as error:
        msg = f"could not start {command[0]}: {error}"
        raise WindowsBuildError(msg) from error
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as log:
        log.write(f"$ {' '.join(command)}\n")
        log.write(result.stdout)
        log.write(result.stderr)
        log.write("\n")
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        msg = f"{command[0]} failed ({result.returncode}): {detail[-2000:]}"
        raise WindowsBuildError(msg)


def _tooling_harness(
    workspace: BenchmarkWorkspace,
    case: BenchmarkCase,
    suffix: str,
) -> Path:
    from vdentify.benchmark.build import _ensure_tooling

    tooling = _ensure_tooling(workspace, case)
    path = tooling / "projects" / case.project / f"{case.harness}{suffix}"
    if not path.is_file():
        msg = f"Windows harness source is missing: {path}"
        raise WindowsBuildError(msg)
    return path


def _direct_compile(
    command: list[str],
    *,
    output: Path,
    log_path: Path,
) -> None:
    command.extend(["-o", str(output)])
    _run(command, cwd=None, log_path=log_path)
    if not output.is_file():
        msg = f"Windows compiler produced no executable: {output}"
        raise WindowsBuildError(msg)


def _build_lcms(
    workspace: BenchmarkWorkspace,
    case: BenchmarkCase,
    source: Path,
    destination: Path,
    log_path: Path,
) -> None:
    harness = _tooling_harness(workspace, case, ".c")
    sources = sorted((source / "src").glob("*.c"))
    if not sources:
        msg = f"Little CMS sources are missing under {source / 'src'}"
        raise WindowsBuildError(msg)
    _direct_compile(
        [
            _CC,
            "-O1",
            "-g",
            "-fno-omit-frame-pointer",
            "-I",
            str(source / "include"),
            *(str(path) for path in sources),
            str(harness),
            str(_FUZZ_DRIVER),
            "-lm",
        ],
        output=destination,
        log_path=log_path,
    )


def _build_mongoose(
    _workspace: BenchmarkWorkspace,
    _case: BenchmarkCase,
    source: Path,
    destination: Path,
    log_path: Path,
) -> None:
    harness = source / "test" / "fuzz.c"
    if not harness.is_file():
        msg = f"Mongoose fuzz target is missing: {harness}"
        raise WindowsBuildError(msg)
    _direct_compile(
        [
            _CC,
            "-O1",
            "-g",
            "-fno-omit-frame-pointer",
            "-I",
            str(source),
            "-I",
            str(source / "test"),
            str(harness),
            str(_FUZZ_DRIVER),
            "-lws2_32",
        ],
        output=destination,
        log_path=log_path,
    )


def _write_mingw_toolchain(path: Path) -> None:
    path.write_text(
        "set(CMAKE_SYSTEM_NAME Windows)\n"
        "set(CMAKE_SYSTEM_PROCESSOR AMD64)\n"
        f"set(CMAKE_C_COMPILER {_CC})\n"
        "set(CMAKE_RC_COMPILER x86_64-w64-mingw32-windres)\n",
        encoding="utf-8",
    )


def _cmake_library(
    source: Path,
    build: Path,
    *,
    target: str,
    archive_name: str,
    options: tuple[str, ...],
    log_path: Path,
) -> Path:
    toolchain = build.parent / "mingw.cmake"
    _write_mingw_toolchain(toolchain)
    _run(
        [
            "cmake",
            "-S",
            str(source),
            "-B",
            str(build),
            f"-DCMAKE_TOOLCHAIN_FILE={toolchain}",
            # Empty, so CMake appends no configuration flags of its own:
            # RelWithDebInfo put -O2 -DNDEBUG after the -O1 below, and the last
            # -O wins, so the library built at -O2 while the Linux side is -O1.
            "-DCMAKE_BUILD_TYPE=",
            "-DCMAKE_C_FLAGS=-O1 -g -fno-omit-frame-pointer",
            "-DBUILD_SHARED_LIBS=OFF",
            *options,
        ],
        cwd=None,
        log_path=log_path,
    )
    _run(
        ["cmake", "--build", str(build), "--target", target, "--parallel", "2"],
        cwd=None,
        log_path=log_path,
    )
    archive = build / archive_name
    if not archive.is_file():
        msg = f"CMake produced no Windows static library: {archive}"
        raise WindowsBuildError(msg)
    return archive


def _build_libxml2(
    _workspace: BenchmarkWorkspace,
    case: BenchmarkCase,
    source: Path,
    destination: Path,
    log_path: Path,
) -> None:
    harness = source / "fuzz" / f"{case.harness}.c"
    common = source / "fuzz" / "fuzz.c"
    if not harness.is_file() or not common.is_file():
        msg = f"libxml2 fuzz target sources are missing for {case.harness}"
        raise WindowsBuildError(msg)
    with tempfile.TemporaryDirectory(prefix=f"{case.case_id}-libxml2-") as directory:
        build = Path(directory) / "build"
        library = _cmake_library(
            source,
            build,
            target="LibXml2",
            archive_name="libxml2.a",
            options=(
                "-DLIBXML2_WITH_PYTHON=OFF",
                "-DLIBXML2_WITH_ICONV=OFF",
                "-DLIBXML2_WITH_LZMA=OFF",
                "-DLIBXML2_WITH_ZLIB=OFF",
                "-DLIBXML2_WITH_PROGRAMS=OFF",
                "-DLIBXML2_WITH_TESTS=OFF",
            ),
            log_path=log_path,
        )
        _direct_compile(
            [
                _CC,
                "-O1",
                "-g",
                "-fno-omit-frame-pointer",
                "-DLIBXML_STATIC",
                "-include",
                str(_STRNDUP_SHIM),
                "-I",
                str(build),
                "-I",
                str(source / "include"),
                str(harness),
                str(common),
                str(_FUZZ_DRIVER),
                str(library),
                "-lws2_32",
                "-lbcrypt",
            ],
            output=destination,
            log_path=log_path,
        )


# The defines the AIxCC sqlite3 build.sh adds to CFLAGS, so the Windows harness
# compiles the same feature set (LSM, and the zlib-gated shell extensions) as the
# Linux one. Linking -lz needs the MinGW zlib (Debian: libz-mingw-w64-dev).
_SQLITE_DEFINES = (
    "-DSQLITE_MAX_LENGTH=128000000",
    "-DSQLITE_MAX_SQL_LENGTH=128000000",
    "-DSQLITE_MAX_MEMORY=25000000",
    "-DSQLITE_PRINTF_PRECISION_LIMIT=1048576",
    "-DSQLITE_DEBUG=1",
    "-DSQLITE_MAX_PAGE_COUNT=16384",
    "-DSQLITE_HAVE_ZLIB=1",
    "-DSQLITE_ENABLE_LSM",
    "-DSQLITE_OMIT_LOAD_EXTENSION",
)


def _build_sqlite3(
    _workspace: BenchmarkWorkspace,
    case: BenchmarkCase,
    source: Path,
    destination: Path,
    log_path: Path,
) -> None:
    harness = source / "test" / f"{case.harness}.c"
    if not harness.is_file():
        msg = f"SQLite fuzz target is missing for {case.harness}: {harness}"
        raise WindowsBuildError(msg)
    with tempfile.TemporaryDirectory(prefix="sqlite-windows-") as directory:
        build = Path(directory)
        _run(
            [
                str(source / "configure"),
                "--host=x86_64-w64-mingw32",
                "--disable-tcl",
                "--disable-shared",
                "--disable-load-extension",
            ],
            cwd=build,
            log_path=log_path,
        )
        _run(
            ["make", "--jobs=2", "sqlite3.c", "shell.c"],
            cwd=build,
            log_path=log_path,
        )
        amalgamation = build / "sqlite3.c"
        shell = build / "shell.c"
        if not amalgamation.is_file() or not shell.is_file():
            msg = f"SQLite amalgamation or shell source was not generated under {build}"
            raise WindowsBuildError(msg)
        includes = ["-I", str(build)]
        # Revisions whose amalgamation carries LSM include its private headers
        # by name, as main.mk does with -I$(TOP)/ext/lsm1.
        if (source / "ext" / "lsm1").is_dir():
            includes.extend(["-I", str(source / "ext" / "lsm1")])
        shell_object = build / "shell.o"
        _run(
            [
                _CC,
                "-O1",
                "-g",
                "-fno-omit-frame-pointer",
                *_SQLITE_DEFINES,
                "-Dmain=shell_main",
                *includes,
                "-c",
                str(shell),
                "-o",
                str(shell_object),
            ],
            cwd=None,
            log_path=log_path,
        )
        _direct_compile(
            [
                _CC,
                "-O1",
                "-g",
                "-fno-omit-frame-pointer",
                *_SQLITE_DEFINES,
                *includes,
                str(amalgamation),
                str(harness),
                str(_FUZZ_DRIVER),
                str(shell_object),
                "-lz",
            ],
            output=destination,
            log_path=log_path,
        )


def _build_dav1d(
    _workspace: BenchmarkWorkspace,
    case: BenchmarkCase,
    source: Path,
    destination: Path,
    log_path: Path,
) -> None:
    executable = case.harness.split("@", 1)[0]
    with tempfile.TemporaryDirectory(prefix="dav1d-windows-") as directory:
        build = Path(directory) / "build"
        cross_file = source / "package" / "crossfiles" / "x86_64-w64-mingw32.meson"
        _run(
            [
                "uv",
                "tool",
                "run",
                "--from",
                "meson",
                "--with",
                "ninja",
                "meson",
                "setup",
                str(build),
                str(source),
                "--cross-file",
                str(cross_file),
                "--buildtype=plain",
                "-Dc_args=-O1 -g -fno-omit-frame-pointer",
                # plain counts as a release build for b_ndebug=if-release and
                # adds -DNDEBUG; the Linux debugoptimized build keeps asserts.
                "-Db_ndebug=false",
                "-Ddefault_library=static",
                "-Denable_asm=false",
                "-Denable_tools=false",
                "-Denable_tests=true",
                "-Dxxhash_muxer=disabled",
            ],
            cwd=None,
            log_path=log_path,
        )
        _run(
            [
                "uv",
                "tool",
                "run",
                "--from",
                "meson",
                "--with",
                "ninja",
                "meson",
                "compile",
                "-C",
                str(build),
                "-j",
                "2",
                executable,
            ],
            cwd=None,
            log_path=log_path,
        )
        built = build / "tests" / "libfuzzer" / f"{executable}.exe"
        if not built.is_file():
            msg = f"dav1d did not produce {built}"
            raise WindowsBuildError(msg)
        shutil.copy2(built, destination)


_WINDOWS_BUILDERS: dict[
    str,
    Callable[[BenchmarkWorkspace, BenchmarkCase, Path, Path, Path], None],
] = {
    "lcms": _build_lcms,
    "mongoose": _build_mongoose,
    "libxml2": _build_libxml2,
    "sqlite3": _build_sqlite3,
    "dav1d": _build_dav1d,
}


def windows_build_fingerprint(case: BenchmarkCase) -> str:
    digest = hashlib.sha256()
    digest.update(Path(__file__).read_bytes())
    digest.update(_FUZZ_DRIVER.read_bytes())
    digest.update(_STRNDUP_SHIM.read_bytes())
    digest.update(case.project.encode())
    digest.update(case.harness.encode())
    digest.update(case.fuzz_tooling_url.encode())
    digest.update(case.fuzz_tooling_ref.encode())
    return f"sha256:{digest.hexdigest()}"


def build_windows_harness(
    workspace: BenchmarkWorkspace,
    case: BenchmarkCase,
    *,
    source: Path,
    destination: Path,
    log_path: Path,
) -> None:
    builder = _WINDOWS_BUILDERS.get(case.project)
    if builder is None:
        msg = f"no Windows build recipe for project {case.project!r}"
        raise WindowsBuildError(msg)
    destination.parent.mkdir(parents=True, exist_ok=True)
    builder(workspace, case, source, destination, log_path)
