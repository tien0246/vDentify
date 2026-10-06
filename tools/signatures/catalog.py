#!/usr/bin/env python3
"""Build and verify the repository-owned FLIRT catalog."""

import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from preprocessor.symbols.catalog import CATALOG_SCHEMA_VERSION, file_sha256, load_catalog
from tools.signatures.releases import (
    _target_c_compiler_version,
    build_release,
    get_library_recipe,
    load_release_manifest,
)

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
DATABASE_ROOT = REPOSITORY_ROOT / "signatures"
FLAIR_PROCESSOR_IDS = {
    "arm": 13,
    "x86": 0,
}
MATRIX_TARGETS = {
    "linux_x86_64": ("linux", "x86", "x86_64", "elf", "sysv", "pelf"),
    "linux_arm64": ("linux", "arm", "arm64", "elf", "sysv", "pelf"),
    "windows_x86_64": ("windows", "x86", "x86_64", "pe", "msvc", "pcf"),
    "windows_arm64": ("windows", "arm", "arm64", "pe", "msvc", "pcf"),
}
PLATFORM_MATRIX_TARGETS = {
    platform: {
        target_name: target
        for target_name, target in MATRIX_TARGETS.items()
        if target[0] == platform
    }
    for platform in ("linux", "windows")
}


def _write_catalog(root: Path, entries: list[dict[str, object]]) -> None:
    document = {"schema_version": CATALOG_SCHEMA_VERSION, "entries": entries}
    (root / "catalog.json").write_text(
        json.dumps(document, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def _load_document(root: Path) -> dict[str, object]:
    document = json.loads((root / "catalog.json").read_text(encoding="utf-8"))
    if type(document) is not dict:
        msg = "Catalog root must be an object"
        raise ValueError(msg)
    return document


def _remove_family(root: Path, family: str) -> None:
    document = _load_document(root)
    entries = document.get("entries")
    if type(entries) is not list:
        msg = "Catalog entries must be an array"
        raise ValueError(msg)
    retained: list[dict[str, object]] = []
    for entry in entries:
        if type(entry) is not dict:
            msg = "Catalog entry must be an object"
            raise ValueError(msg)
        library = entry.get("library")
        if type(library) is not dict:
            msg = "Catalog library metadata must be an object"
            raise ValueError(msg)
        if library.get("family") == family:
            path = entry.get("path")
            if type(path) is str:
                (root / path).unlink(missing_ok=True)
        else:
            retained.append(entry)
    _write_catalog(root, retained)
    family_directory = root / "files" / family
    if family_directory.exists():
        shutil.rmtree(family_directory)


def _remove_collision_patterns(pattern_file: Path, report: str) -> int:
    """Remove every FLAIR pattern identified as ambiguous by sigmake."""
    collision_patterns = set(re.findall(r"^;;; Pattern: ([0-9A-F.]+)$", report, re.MULTILINE))
    if not collision_patterns:
        msg = f"Unrecognized FLAIR collision report:\n{report}"
        raise RuntimeError(msg)

    pattern_lines = pattern_file.read_text(encoding="utf-8").splitlines()
    filtered_lines = [
        line
        for line in pattern_lines
        if not any(line.startswith(f"{pattern} ") for pattern in collision_patterns)
    ]
    removed_count = len(pattern_lines) - len(filtered_lines)
    if removed_count < len(collision_patterns):
        msg = (
            "Could not remove every reviewed collision pattern: removed "
            f"{removed_count} of {len(collision_patterns)}"
        )
        raise RuntimeError(msg)
    pattern_file.write_text("\n".join(filtered_lines) + "\n", encoding="utf-8")
    return removed_count


def _run_flair(
    archive: Path,
    output_dir: Path,
    parser: str,
    architecture: str,
    library_name: str,
    collision_report: Path,
) -> Path:
    mount_archive = f"/input/archive{archive.suffix.casefold()}"
    pattern = "/output/library.pat"
    signature = "/output/library.sig"
    common = [
        "docker",
        "run",
        "--rm",
        "--platform",
        "linux/amd64",
        "--user",
        f"{os.getuid()}:{os.getgid()}",
        "--entrypoint",
    ]
    mounts = [
        "-v",
        f"{archive.resolve()}:{mount_archive}:ro",
        "-v",
        f"{output_dir.resolve()}:/output",
        "-w",
        "/output",
        "vdentify-preprocessor",
    ]
    parser_path = f"/opt/ida/tools/flair/{parser}"
    parser_options = ["-f", "-P"] if parser == "pelf" else ["-S", "-P"]
    subprocess.run(
        [*common, parser_path, *mounts, *parser_options, mount_archive, pattern],
        check=True,
    )
    sigmake_command = [
        *common,
        "/opt/ida/tools/flair/sigmake",
        *mounts,
        "-X",
        f"-p{FLAIR_PROCESSOR_IDS[architecture]}",
        f"-n{library_name}",
        pattern,
        signature,
    ]
    result = subprocess.run(sigmake_command, check=False, capture_output=True, text=True)
    if result.returncode != 0:
        collision_file = output_dir / "library.exc"
        report = (
            collision_file.read_text(encoding="utf-8", errors="replace")
            if collision_file.is_file()
            else result.stderr or result.stdout
        )
        collision_report.parent.mkdir(parents=True, exist_ok=True)
        collision_report.write_text(report, encoding="utf-8")
        if not collision_file.is_file():
            groups = report.count(";;; Pattern:")
            names = re.findall(r"^;;;   (.+?)\s+\(collision\)$", report, re.MULTILINE)
            examples = ", ".join(names[:12])
            msg = (
                f"FLAIR collision review required: {groups} groups, "
                f"{len(names)} ambiguous leaves; examples: {examples}. "
                f"Full report: {collision_report.resolve()}."
            )
            raise RuntimeError(msg)
        pattern_file = output_dir / "library.pat"
        _remove_collision_patterns(pattern_file, report)
        collision_file.unlink()
        (output_dir / "library.sig").unlink(missing_ok=True)
        subprocess.run(sigmake_command, check=True)
    produced = output_dir / "library.sig"
    if not produced.is_file():
        msg = "FLAIR completed without producing library.sig"
        raise RuntimeError(msg)
    return produced


def _matrix_entry(
    args: argparse.Namespace,
    root: Path,
    target_name: str,
    archive: Path,
    target_scope: str,
) -> dict[str, object]:
    platform, architecture, architecture_dir, file_format, abi, parser = MATRIX_TARGETS[target_name]
    target_toolchain = getattr(args, "target_toolchains", {}).get(target_name, args.toolchain)
    target_build = args.build
    target_build_detail = getattr(args, "target_builds", {}).get(target_name)
    if target_build_detail:
        target_build = f"{target_build}; {target_build_detail}"
    relative_path = (
        Path("files")
        / args.family
        / args.version
        / platform
        / architecture_dir
        / f"{args.artifact.removesuffix('.a')}.sig"
    )
    destination = root / relative_path
    destination.parent.mkdir(parents=True, exist_ok=True)
    collision_report = (
        args.collision_report_dir
        / args.family
        / args.version
        / platform
        / architecture_dir
        / f"{args.artifact.removesuffix('.a')}.exc"
    )
    with tempfile.TemporaryDirectory(prefix="vdentify-flair-") as temporary:
        produced = _run_flair(
            archive=archive,
            output_dir=Path(temporary),
            parser=parser,
            architecture=architecture,
            library_name=(
                f"{args.family} {args.version} {args.artifact} {platform}-{architecture_dir}"
            ),
            collision_report=collision_report,
        )
        shutil.copy2(produced, destination)
    digest = file_sha256(destination)
    archive_digest = file_sha256(archive)
    return {
        "id": f"{target_toolchain}:{digest}",
        "path": relative_path.as_posix(),
        "sha256": digest,
        "target": {
            "platforms": [platform],
            "architectures": [architecture],
            "bitnesses": [64],
            "file_formats": [file_format],
            "abis": [abi],
        },
        "library": {
            "family": args.family,
            "artifact": args.artifact,
            "version": args.version,
            "target_scope": target_scope,
            "symbol_markers": args.symbol_marker,
            "string_markers": args.string_marker,
        },
        "source": {
            "name": args.source_name,
            "url": args.source_url,
            "revision": args.source_revision,
            "license": args.license,
            "build": (
                f"{target_build}; target={platform}-{architecture_dir}; "
                f"source sha256={args.source_sha256}; "
                f"archive sha256={archive_digest}"
            ),
        },
    }


def _update_target_matrix(
    args: argparse.Namespace,
    targets: dict[str, tuple[str, str, str, str, str, str]],
    target_scope: str,
    root: Path,
) -> None:
    if not args.artifact.endswith(".a") or Path(args.artifact).name != args.artifact:
        msg = "--artifact must be a static-archive filename ending in .a"
        raise ValueError(msg)
    archives = {target_name: Path(getattr(args, target_name)).resolve() for target_name in targets}
    missing = [path for path in archives.values() if not path.is_file()]
    if missing:
        msg = f"Matrix archives do not exist: {missing}"
        raise FileNotFoundError(msg)

    with tempfile.TemporaryDirectory(
        prefix=".vdentify-signature-database-",
        dir=DATABASE_ROOT.parent,
    ) as temporary:
        staging = Path(temporary) / "signatures"
        shutil.copytree(root, staging)
        _update_target_matrix_in_place(
            args,
            targets,
            target_scope,
            staging,
            archives,
        )

        backup = Path(temporary) / "previous"
        Path(root).replace(backup)
        try:
            Path(staging).replace(root)
        except BaseException:
            Path(backup).replace(root)
            raise


def _update_target_matrix_in_place(
    args: argparse.Namespace,
    targets: dict[str, tuple[str, str, str, str, str, str]],
    target_scope: str,
    root: Path,
    archives: dict[str, Path],
) -> None:
    document = _load_document(root)
    entries = document.get("entries")
    if type(entries) is not list:
        msg = "Catalog entries must be an array"
        raise ValueError(msg)
    identity = (args.family, args.version, args.artifact)
    retained: list[dict[str, object]] = []
    for entry in entries:
        if type(entry) is not dict:
            msg = "Catalog entry must be an object"
            raise ValueError(msg)
        library = entry.get("library")
        if type(library) is not dict:
            msg = "Catalog library metadata must be an object"
            raise ValueError(msg)
        current_identity = (
            library.get("family"),
            library.get("version"),
            library.get("artifact"),
        )
        if current_identity == identity:
            old_path = entry.get("path")
            if type(old_path) is str:
                (root / old_path).unlink(missing_ok=True)
        else:
            retained.append(entry)
    target_names = tuple(targets)

    def build_entry(target_name: str) -> dict[str, object]:
        return _matrix_entry(
            args,
            root,
            target_name,
            archives[target_name],
            target_scope,
        )

    with ThreadPoolExecutor(max_workers=len(target_names)) as executor:
        generated = list(executor.map(build_entry, target_names))
    _write_catalog(
        root,
        sorted([*retained, *generated], key=lambda entry: str(entry["path"])),
    )
    load_catalog(root)


def _replace_target_matrix(
    args: argparse.Namespace,
    targets: dict[str, tuple[str, str, str, str, str, str]],
    target_scope: str,
) -> None:
    _update_target_matrix(args, targets, target_scope, DATABASE_ROOT)


def build_matrix(args: argparse.Namespace) -> None:
    _replace_target_matrix(args, MATRIX_TARGETS, "portable")


def build_platform_matrix(args: argparse.Namespace) -> None:
    target_archives = {
        f"{args.platform}_x86_64": args.x86_64,
        f"{args.platform}_arm64": args.arm64,
    }
    for target_name, archive in target_archives.items():
        setattr(args, target_name, archive)
    _replace_target_matrix(
        args,
        PLATFORM_MATRIX_TARGETS[args.platform],
        args.platform,
    )


def sync_family(args: argparse.Namespace) -> None:
    recipe = get_library_recipe(args.family)
    if recipe.build_system != "deb":
        zig_version = subprocess.run(
            [str(args.zig), "version"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        expected_version = recipe.toolchain.removeprefix("zig-")
        if zig_version != expected_version:
            msg = f"{recipe.family} requires Zig {expected_version}, found {zig_version}"
            raise RuntimeError(msg)

    with tempfile.TemporaryDirectory(
        prefix=".vdentify-signature-sync-",
        dir=DATABASE_ROOT.parent,
    ) as temporary:
        temporary_root = Path(temporary)
        staging = temporary_root / "signatures"
        shutil.copytree(DATABASE_ROOT, staging)
        _remove_family(staging, recipe.family)
        work_dir = args.work_dir.resolve()
        work_dir.mkdir(parents=True, exist_ok=True)

        for release in recipe.versions:
            built = build_release(recipe, release, args.zig.resolve(), work_dir)
            # Built once and named, because these expressions do not fit a line
            # and an f-string cannot be split across a placeholder.
            generation_summary = (
                " | ".join(
                    " ".join(item.command) for item in recipe.generation_commands
                )
                or "none"
            )
            source_replacement_summary = (
                ",".join(
                    item.path
                    for item in recipe.source_replacements
                    if release.version in item.versions
                )
                or "none"
            )
            configured_replacement_summary = (
                ",".join(
                    item.path
                    for item in recipe.configured_replacements
                    if release.version in item.versions
                )
                or "none"
            )
            configure_option_summary = " ".join(
                release.configure_options
                if release.configure_options is not None
                else recipe.configure_options
            ) or "none"
            release_target_configurations = release.target_configurations or {}
            effective_target_configurations = {
                **recipe.target_configurations,
                **release_target_configurations,
            }
            target_configuration_summary = ";".join(
                f"{target_name}={' '.join(effective_target_configurations[target_name])}"
                for target_name in recipe.targets
            )
            for artifact in recipe.artifacts:
                target_toolchains = {
                    target_name: _target_c_compiler_version(compiler)
                    for target_name, compiler in recipe.target_c_compilers.items()
                }
                target_builds = {
                    target_name: (
                        f"target compiler={compiler}; "
                        f"compiler_version={_target_c_compiler_version(compiler)}; "
                        f"target flags={' '.join(recipe.target_compile_flags.get(target_name, ()))}"
                    )
                    for target_name, compiler in recipe.target_c_compilers.items()
                }
                namespace = argparse.Namespace(
                    **built.archives[artifact.name],
                    family=recipe.family,
                    artifact=artifact.name,
                    version=release.version,
                    symbol_marker=list(recipe.symbol_markers),
                    string_marker=list(recipe.string_markers),
                    collision_report_dir=args.collision_report_dir.resolve(),
                    toolchain=recipe.toolchain,
                    target_toolchains=target_toolchains,
                    target_builds=target_builds,
                    source_name=recipe.source_name,
                    source_url=built.source_url,
                    source_revision=release.revision,
                    source_sha256=built.source_sha256,
                    license=recipe.license,
                    build=(
                        f"{recipe.build_system} static archive; "
                        f"configure options={configure_option_summary}; "
                        f"target configurations={target_configuration_summary}; "
                        f"flags={' '.join(recipe.compile_flags)}; "
                        f"generation tools={','.join(recipe.generation_tools) or 'none'}; "
                        f"generation={generation_summary}; "
                        f"source replacements={source_replacement_summary}; "
                        f"configured replacements={configured_replacement_summary}"
                    ),
                )
                _update_target_matrix_in_place(
                    namespace,
                    {target_name: MATRIX_TARGETS[target_name] for target_name in recipe.targets},
                    (
                        "portable"
                        if len(recipe.targets) == len(MATRIX_TARGETS)
                        else MATRIX_TARGETS[recipe.targets[0]][0]
                    ),
                    staging,
                    built.archives[artifact.name],
                )

        backup = temporary_root / "previous"
        Path(DATABASE_ROOT).replace(backup)
        try:
            Path(staging).replace(DATABASE_ROOT)
        except BaseException:
            Path(backup).replace(DATABASE_ROOT)
            raise


def _manifest_identities() -> set[tuple[str, str, str, str, str, int]]:
    expected: set[tuple[str, str, str, str, str, int]] = set()
    for recipe in load_release_manifest():
        for release in recipe.versions:
            for artifact in recipe.artifacts:
                for target_name in recipe.targets:
                    platform, architecture, _, _, _, _ = MATRIX_TARGETS[target_name]
                    expected.add(
                        (
                            recipe.family,
                            release.version,
                            artifact.name,
                            platform,
                            architecture,
                            64,
                        ),
                    )
    return expected


def _verify_manifest_coverage(root: Path) -> None:
    candidates = load_catalog(root)
    actual = {
        (
            candidate.library.family,
            candidate.library.version,
            candidate.library.artifact,
            candidate.target.platforms[0],
            candidate.target.architectures[0],
            candidate.target.bitnesses[0],
        )
        for candidate in candidates
    }
    expected = _manifest_identities()
    missing = sorted(expected - actual)
    unexpected = sorted(actual - expected)
    if missing or unexpected:
        details = []
        if missing:
            details.append(f"missing={missing[:10]}")
        if unexpected:
            details.append(f"unexpected={unexpected[:10]}")
        raise RuntimeError("FLIRT catalog does not match releases.json: " + "; ".join(details))


def prune() -> None:
    candidates = load_catalog(DATABASE_ROOT)
    expected = _manifest_identities()
    retained_paths: set[Path] = set()
    retained_entries: list[dict[str, object]] = []
    document = _load_document(DATABASE_ROOT)
    entries = document.get("entries")
    if type(entries) is not list:
        msg = "Catalog entries must be an array"
        raise ValueError(msg)
    for candidate, entry in zip(candidates, entries, strict=True):
        identity = (
            candidate.library.family,
            candidate.library.version,
            candidate.library.artifact,
            candidate.target.platforms[0],
            candidate.target.architectures[0],
            candidate.target.bitnesses[0],
        )
        if identity in expected:
            if type(entry) is not dict:
                msg = "Catalog entry must be an object"
                raise ValueError(msg)
            retained_entries.append(entry)
            retained_paths.add(candidate.path.resolve())
    for path in (DATABASE_ROOT / "files").rglob("*.sig"):
        if path.resolve() not in retained_paths:
            path.unlink()
    _write_catalog(DATABASE_ROOT, retained_entries)


def verify() -> None:
    candidates = load_catalog(DATABASE_ROOT)
    _verify_manifest_coverage(DATABASE_ROOT)
    {candidate.library.family for candidate in candidates}
    {(candidate.library.family, candidate.library.version) for candidate in candidates}
    {
        (
            candidate.library.family,
            candidate.library.version,
            candidate.library.artifact,
        )
        for candidate in candidates
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("verify")
    subparsers.add_parser("prune")
    sync = subparsers.add_parser("sync-family")
    sync.add_argument("--family", required=True)
    sync.add_argument("--zig", type=Path, required=True)
    sync.add_argument("--work-dir", type=Path, required=True)
    sync.add_argument("--collision-report-dir", type=Path, required=True)
    build = subparsers.add_parser("build-matrix")
    for target_name in MATRIX_TARGETS:
        build.add_argument(
            f"--{target_name.replace('_', '-')}",
            dest=target_name,
            type=Path,
            required=True,
        )
    platform_build = subparsers.add_parser("build-platform-matrix")
    platform_build.add_argument("--platform", choices=("linux", "windows"), required=True)
    platform_build.add_argument("--x86-64", dest="x86_64", type=Path, required=True)
    platform_build.add_argument("--arm64", type=Path, required=True)
    for command in (build, platform_build):
        command.add_argument("--family", required=True)
        command.add_argument("--artifact", required=True)
        command.add_argument("--version", required=True)
        command.add_argument("--symbol-marker", action="append", default=[])
        command.add_argument("--string-marker", action="append", default=[])
        command.add_argument("--collision-report-dir", type=Path, required=True)
        command.add_argument("--toolchain", required=True)
        command.add_argument("--source-name", required=True)
        command.add_argument("--source-url", required=True)
        command.add_argument("--source-revision", required=True)
        command.add_argument("--source-sha256", required=True)
        command.add_argument("--license", required=True)
        command.add_argument("--build", required=True)
    return parser


def main() -> None:
    args = _parser().parse_args()
    if args.command == "build-matrix":
        build_matrix(args)
    elif args.command == "build-platform-matrix":
        build_platform_matrix(args)
    elif args.command == "sync-family":
        sync_family(args)
    elif args.command == "prune":
        prune()
    else:
        verify()


if __name__ == "__main__":
    main()
