"""Build reproducible static archive matrices from curated upstream releases."""

from __future__ import annotations

import hashlib
import json
import os
import shlex
import shutil
import subprocess
import tarfile
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.error import HTTPError

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
RELEASE_MANIFEST = REPOSITORY_ROOT / "signatures" / "releases.json"
RELEASE_MANIFEST_SCHEMA_VERSION = 1
TARGETS = {
    "linux_x86_64": ("linux", "x86_64-linux-gnu"),
    "linux_arm64": ("linux", "aarch64-linux-gnu"),
    "windows_x86_64": ("windows", "x86_64-windows-gnu"),
    "windows_arm64": ("windows", "aarch64-windows-gnu"),
}
AUTOTOOLS_HOSTS = {
    "linux_x86_64": "x86_64-linux-gnu",
    "linux_arm64": "aarch64-linux-gnu",
    "windows_x86_64": "x86_64-w64-mingw32",
    "windows_arm64": "aarch64-w64-mingw32",
}
BUILD_MAX_WORKERS = min(16, os.cpu_count() or 1)
DOWNLOAD_RETRY_DELAYS = (5, 15, 45, 135)


@dataclass(frozen=True)
class Release:
    version: str
    revision: str
    source_locator: str
    target_source_locators: dict[str, str]
    configure_options: tuple[str, ...] | None = None
    source_url: str | None = None
    target_configurations: dict[str, tuple[str, ...]] | None = None


@dataclass(frozen=True)
class ArtifactRecipe:
    name: str
    required_sources: tuple[str, ...]
    optional_sources: tuple[str, ...]
    required_source_globs: tuple[str, ...]
    optional_source_globs: tuple[str, ...]
    built_archive_path: str | None
    built_archive_glob: str | None


@dataclass(frozen=True)
class GeneratedFileRecipe:
    destination: str
    source: str
    exclude_line_prefixes: tuple[str, ...]


@dataclass(frozen=True)
class GenerationCommandRecipe:
    destination: str
    command: tuple[str, ...]


@dataclass(frozen=True)
class SourceReplacementRecipe:
    path: str
    versions: tuple[str, ...]
    before: str
    after: str


@dataclass(frozen=True)
class ConfiguredReplacementRecipe:
    path: str
    versions: tuple[str, ...]
    targets: tuple[str, ...]
    before: str
    after: str


@dataclass(frozen=True)
class LibraryRecipe:
    family: str
    source_name: str
    source_url_template: str
    upstream_repository: str
    release_limit: int
    available_stable_releases: int
    releases_checked_at: str
    license: str
    toolchain: str
    targets: tuple[str, ...]
    build_system: str
    cmake_options: tuple[str, ...]
    cmake_targets: tuple[str, ...]
    configure_command: tuple[str, ...]
    configure_options: tuple[str, ...]
    target_configurations: dict[str, tuple[str, ...]]
    target_compile_flags: dict[str, tuple[str, ...]]
    target_c_compilers: dict[str, str]
    make_targets: tuple[str, ...]
    compile_flags: tuple[str, ...]
    version_defines: dict[str, tuple[str, ...]]
    platform_defines: dict[str, tuple[str, ...]]
    target_defines: dict[str, tuple[str, ...]]
    platform_undefines: dict[str, tuple[str, ...]]
    platform_include_headers: dict[str, tuple[str, ...]]
    include_directories: tuple[str, ...]
    generated_files: tuple[GeneratedFileRecipe, ...]
    generation_commands: tuple[GenerationCommandRecipe, ...]
    source_replacements: tuple[SourceReplacementRecipe, ...]
    configured_replacements: tuple[ConfiguredReplacementRecipe, ...]
    generation_tools: tuple[str, ...]
    artifacts: tuple[ArtifactRecipe, ...]
    symbol_markers: tuple[str, ...]
    string_markers: tuple[str, ...]
    versions: tuple[Release, ...]


@dataclass(frozen=True)
class BuiltRelease:
    recipe: LibraryRecipe
    release: Release
    source_url: str
    source_sha256: str
    archives: dict[str, dict[str, Path]]


def _require_object(value: object, context: str) -> dict[str, object]:
    if type(value) is not dict:
        msg = f"{context} must be an object"
        raise ValueError(msg)
    return value


def _require_string(value: object, context: str) -> str:
    if type(value) is not str or not value:
        msg = f"{context} must be a non-empty string"
        raise ValueError(msg)
    return value


def _require_strings(value: object, context: str) -> tuple[str, ...]:
    if type(value) is not list or any(type(item) is not str or not item for item in value):
        msg = f"{context} must be an array of non-empty strings"
        raise ValueError(msg)
    return tuple(value)


def _parse_artifact(value: object, context: str) -> ArtifactRecipe:
    item = _require_object(value, context)
    name = _require_string(item.get("name"), f"{context}.name")
    if Path(name).name != name or not name.endswith(".a"):
        msg = f"{context}.name must be a static archive filename"
        raise ValueError(msg)
    raw_built_archive_path = item.get("built_archive_path")
    if raw_built_archive_path is not None:
        built_archive_path = _require_string(
            raw_built_archive_path,
            f"{context}.built_archive_path",
        )
        if Path(built_archive_path).is_absolute() or ".." in Path(built_archive_path).parts:
            msg = f"{context}.built_archive_path must stay within the build directory"
            raise ValueError(msg)
    else:
        built_archive_path = None
    raw_built_archive_glob = item.get("built_archive_glob")
    built_archive_glob = (
        None
        if raw_built_archive_glob is None
        else _require_string(
            raw_built_archive_glob,
            f"{context}.built_archive_glob",
        )
    )
    if built_archive_glob is not None and (
        Path(built_archive_glob).is_absolute() or ".." in Path(built_archive_glob).parts
    ):
        msg = f"{context}.built_archive_glob must stay within the build directory"
        raise ValueError(msg)
    return ArtifactRecipe(
        name=name,
        required_sources=_require_strings(
            item.get("required_sources"), f"{context}.required_sources",
        ),
        optional_sources=_require_strings(
            item.get("optional_sources"), f"{context}.optional_sources",
        ),
        required_source_globs=_require_strings(
            item.get("required_source_globs"),
            f"{context}.required_source_globs",
        ),
        optional_source_globs=_require_strings(
            item.get("optional_source_globs"),
            f"{context}.optional_source_globs",
        ),
        built_archive_path=built_archive_path,
        built_archive_glob=built_archive_glob,
    )


def _parse_generated_file(value: object, context: str) -> GeneratedFileRecipe:
    item = _require_object(value, context)
    destination = _require_string(item.get("destination"), f"{context}.destination")
    source = _require_string(item.get("source"), f"{context}.source")
    for path, field in ((destination, "destination"), (source, "source")):
        if Path(path).is_absolute() or ".." in Path(path).parts:
            msg = f"{context}.{field} must stay within the source root"
            raise ValueError(msg)
    return GeneratedFileRecipe(
        destination=destination,
        source=source,
        exclude_line_prefixes=_require_strings(
            item.get("exclude_line_prefixes"),
            f"{context}.exclude_line_prefixes",
        ),
    )


def _parse_generation_command(value: object, context: str) -> GenerationCommandRecipe:
    item = _require_object(value, context)
    destination = _require_string(item.get("destination"), f"{context}.destination")
    if Path(destination).is_absolute() or ".." in Path(destination).parts:
        msg = f"{context}.destination must stay within the source root"
        raise ValueError(msg)
    command = _require_strings(item.get("command"), f"{context}.command")
    if not command:
        msg = f"{context}.command must not be empty"
        raise ValueError(msg)
    return GenerationCommandRecipe(destination=destination, command=command)


def _parse_source_replacement(
    value: object,
    context: str,
) -> SourceReplacementRecipe:
    item = _require_object(value, context)
    path = _require_string(item.get("path"), f"{context}.path")
    if Path(path).is_absolute() or ".." in Path(path).parts:
        msg = f"{context}.path must stay within the source root"
        raise ValueError(msg)
    versions = _require_strings(item.get("versions"), f"{context}.versions")
    if not versions or len(set(versions)) != len(versions):
        msg = f"{context}.versions must be non-empty and unique"
        raise ValueError(msg)
    before = _require_string(item.get("before"), f"{context}.before")
    after = _require_string(item.get("after"), f"{context}.after")
    if before == after:
        msg = f"{context}.before and after must differ"
        raise ValueError(msg)
    return SourceReplacementRecipe(
        path=path,
        versions=versions,
        before=before,
        after=after,
    )


def _parse_configured_replacement(
    value: object,
    context: str,
    declared_targets: tuple[str, ...],
) -> ConfiguredReplacementRecipe:
    item = _require_object(value, context)
    path = _require_string(item.get("path"), f"{context}.path")
    if Path(path).is_absolute() or ".." in Path(path).parts:
        msg = f"{context}.path must stay within the build root"
        raise ValueError(msg)
    versions = _require_strings(item.get("versions"), f"{context}.versions")
    if not versions or len(set(versions)) != len(versions):
        msg = f"{context}.versions must be non-empty and unique"
        raise ValueError(msg)
    targets = _require_strings(item.get("targets"), f"{context}.targets")
    if not targets or len(set(targets)) != len(targets):
        msg = f"{context}.targets must be non-empty and unique"
        raise ValueError(msg)
    undeclared_targets = set(targets) - set(declared_targets)
    if undeclared_targets:
        msg = f"{context}.targets contains undeclared targets: {sorted(undeclared_targets)}"
        raise ValueError(msg)
    before = _require_string(item.get("before"), f"{context}.before")
    after = _require_string(item.get("after"), f"{context}.after")
    if before == after:
        msg = f"{context}.before and after must differ"
        raise ValueError(msg)
    return ConfiguredReplacementRecipe(
        path=path,
        versions=versions,
        targets=targets,
        before=before,
        after=after,
    )


def _parse_recipe(value: object, index: int) -> LibraryRecipe:
    context = f"libraries[{index}]"
    item = _require_object(value, context)
    release_limit = item.get("release_limit")
    if type(release_limit) is not int or release_limit <= 0:
        msg = f"{context}.release_limit must be a positive integer"
        raise ValueError(msg)
    available_stable_releases = item.get("available_stable_releases")
    if type(available_stable_releases) is not int or available_stable_releases <= 0:
        msg = f"{context}.available_stable_releases must be a positive integer"
        raise ValueError(msg)

    targets = _require_strings(
        item.get("targets", list(TARGETS)),
        f"{context}.targets",
    )
    if not targets or len(set(targets)) != len(targets):
        msg = f"{context}.targets must be non-empty and unique"
        raise ValueError(msg)
    unknown_targets = set(targets) - set(TARGETS)
    if unknown_targets:
        msg = f"{context}.targets contains unknown targets: {sorted(unknown_targets)}"
        raise ValueError(msg)

    raw_defines = _require_object(item.get("platform_defines"), f"{context}.platform_defines")
    platform_defines = {
        platform: _require_strings(raw_defines.get(platform), f"{context}.{platform}")
        for platform in ("linux", "windows")
    }
    raw_target_defines = _require_object(
        item.get("target_defines", {}),
        f"{context}.target_defines",
    )
    target_defines = {
        target_name: _require_strings(
            raw_target_defines.get(target_name, []),
            f"{context}.target_defines.{target_name}",
        )
        for target_name in TARGETS
    }
    if "platform_undefines" in item:
        raw_undefines = _require_object(item["platform_undefines"], f"{context}.platform_undefines")
        platform_undefines = {
            platform: _require_strings(
                raw_undefines[platform],
                f"{context}.platform_undefines.{platform}",
            )
            for platform in ("linux", "windows")
        }
    else:
        platform_undefines = {"linux": (), "windows": ()}
    raw_version_defines = _require_object(item.get("version_defines"), f"{context}.version_defines")
    version_defines = {
        version: _require_strings(
            defines,
            f"{context}.version_defines.{version}",
        )
        for version, defines in raw_version_defines.items()
    }
    raw_include_headers = _require_object(
        item.get("platform_include_headers"),
        f"{context}.platform_include_headers",
    )
    platform_include_headers = {
        platform: _require_strings(
            raw_include_headers.get(platform),
            f"{context}.platform_include_headers.{platform}",
        )
        for platform in ("linux", "windows")
    }

    raw_artifacts = item.get("artifacts")
    if type(raw_artifacts) is not list or not raw_artifacts:
        msg = f"{context}.artifacts must be a non-empty array"
        raise ValueError(msg)
    artifacts = tuple(
        _parse_artifact(artifact, f"{context}.artifacts[{artifact_index}]")
        for artifact_index, artifact in enumerate(raw_artifacts)
    )
    raw_generated_files = item.get("generated_files")
    if type(raw_generated_files) is not list:
        msg = f"{context}.generated_files must be an array"
        raise ValueError(msg)
    generated_files = tuple(
        _parse_generated_file(
            generated_file,
            f"{context}.generated_files[{generated_file_index}]",
        )
        for generated_file_index, generated_file in enumerate(raw_generated_files)
    )
    raw_generation_commands = item.get("generation_commands")
    if type(raw_generation_commands) is not list:
        msg = f"{context}.generation_commands must be an array"
        raise ValueError(msg)
    generation_commands = tuple(
        _parse_generation_command(
            generation_command,
            f"{context}.generation_commands[{generation_command_index}]",
        )
        for generation_command_index, generation_command in enumerate(raw_generation_commands)
    )
    raw_source_replacements = item.get("source_replacements", [])
    if type(raw_source_replacements) is not list:
        msg = f"{context}.source_replacements must be an array"
        raise ValueError(msg)
    source_replacements = tuple(
        _parse_source_replacement(
            replacement,
            f"{context}.source_replacements[{replacement_index}]",
        )
        for replacement_index, replacement in enumerate(raw_source_replacements)
    )
    raw_configured_replacements = item.get("configured_replacements", [])
    if type(raw_configured_replacements) is not list:
        msg = f"{context}.configured_replacements must be an array"
        raise ValueError(msg)
    configured_replacements = tuple(
        _parse_configured_replacement(
            replacement,
            f"{context}.configured_replacements[{replacement_index}]",
            targets,
        )
        for replacement_index, replacement in enumerate(raw_configured_replacements)
    )

    raw_versions = item.get("versions")
    if type(raw_versions) is not list or not raw_versions:
        msg = f"{context}.versions must be a non-empty array"
        raise ValueError(msg)
    versions_list: list[Release] = []
    for release_index, release_value in enumerate(raw_versions):
        release_context = f"{context}.versions[{release_index}]"
        release = _require_object(release_value, release_context)
        version = _require_string(release.get("version"), f"{release_context}.version")
        revision = _require_string(release.get("revision"), f"{release_context}.revision")
        raw_source_locator = release.get("source_locator")
        source_locator = (
            revision
            if raw_source_locator is None
            else _require_string(
                raw_source_locator,
                f"{release_context}.source_locator",
            )
        )
        raw_target_source_locators = _require_object(
            release.get("target_source_locators", {}),
            f"{release_context}.target_source_locators",
        )
        target_source_locators = {
            target_name: _require_string(
                locator,
                f"{release_context}.target_source_locators.{target_name}",
            )
            for target_name, locator in raw_target_source_locators.items()
        }
        if set(target_source_locators) - set(targets):
            msg = f"{release_context}.target_source_locators contains an undeclared target"
            raise ValueError(msg)
        raw_configure_options = release.get("configure_options")
        release_configure_options = (
            None
            if raw_configure_options is None
            else _require_strings(
                raw_configure_options,
                f"{release_context}.configure_options",
            )
        )
        if release_configure_options == ():
            msg = f"{release_context}.configure_options must not be empty"
            raise ValueError(msg)
        raw_source_url = release.get("source_url")
        raw_release_configurations = _require_object(
            release.get("target_configurations", {}),
            f"{release_context}.target_configurations",
        )
        release_target_configurations = {
            target_name: _require_strings(
                configurations,
                f"{release_context}.target_configurations.{target_name}",
            )
            for target_name, configurations in raw_release_configurations.items()
        }
        if set(release_target_configurations) - set(targets):
            msg = f"{release_context}.target_configurations contains an undeclared target"
            raise ValueError(msg)
        if any(not configurations for configurations in release_target_configurations.values()):
            msg = f"{release_context}.target_configurations values must not be empty"
            raise ValueError(msg)
        versions_list.append(
            Release(
                version=version,
                revision=revision,
                source_locator=source_locator,
                target_source_locators=target_source_locators,
                configure_options=release_configure_options,
                source_url=(
                    None
                    if raw_source_url is None
                    else _require_string(raw_source_url, f"{release_context}.source_url")
                ),
                target_configurations=(
                    release_target_configurations or None
                ),
            ),
        )
    versions = tuple(versions_list)
    expected_release_count = min(release_limit, available_stable_releases)
    if len(versions) != expected_release_count:
        msg = f"{context}.versions must contain {expected_release_count} releases"
        raise ValueError(msg)
    if len({release.version for release in versions}) != len(versions):
        msg = f"{context}.versions contains duplicate versions"
        raise ValueError(msg)
    unknown_define_versions = set(version_defines) - {release.version for release in versions}
    if unknown_define_versions:
        msg = (
            f"{context}.version_defines contains unknown versions: "
            f"{sorted(unknown_define_versions)}"
        )
        raise ValueError(msg)
    replacement_versions = {
        version for replacement in source_replacements for version in replacement.versions
    }
    unknown_replacement_versions = replacement_versions - {release.version for release in versions}
    if unknown_replacement_versions:
        msg = (
            f"{context}.source_replacements contains unknown versions: "
            f"{sorted(unknown_replacement_versions)}"
        )
        raise ValueError(msg)
    configured_replacement_versions = {
        version for replacement in configured_replacements for version in replacement.versions
    }
    unknown_configured_versions = configured_replacement_versions - {
        release.version for release in versions
    }
    if unknown_configured_versions:
        msg = (
            f"{context}.configured_replacements contains unknown versions: "
            f"{sorted(unknown_configured_versions)}"
        )
        raise ValueError(msg)

    build_system = item.get("build_system", "direct")
    if build_system not in {
        "autotools",
        "cmake",
        "configure_make",
        "deb",
        "direct",
    }:
        msg = f"{context}.build_system must be autotools, cmake, configure_make, deb, or direct"
        raise ValueError(msg)
    cmake_options_value = item.get("cmake_options", [])
    cmake_targets_value = item.get("cmake_targets", [])
    configure_command_value = item.get("configure_command", [])
    configure_options_value = item.get("configure_options", [])
    raw_target_configurations = _require_object(
        item.get("target_configurations", {}),
        f"{context}.target_configurations",
    )
    target_configurations = {
        target_name: _require_strings(
            raw_target_configurations.get(target_name),
            f"{context}.target_configurations.{target_name}",
        )
        for target_name in TARGETS
        if target_name in raw_target_configurations
    }
    raw_target_compile_flags = _require_object(
        item.get("target_compile_flags", {}),
        f"{context}.target_compile_flags",
    )
    undeclared_compile_flag_targets = set(raw_target_compile_flags) - set(targets)
    if undeclared_compile_flag_targets:
        msg = (
            f"{context}.target_compile_flags contains undeclared targets: "
            f"{sorted(undeclared_compile_flag_targets)}"
        )
        raise ValueError(msg)
    target_compile_flags = {
        target_name: _require_strings(
            raw_target_compile_flags[target_name],
            f"{context}.target_compile_flags.{target_name}",
        )
        for target_name in raw_target_compile_flags
    }
    raw_target_c_compilers = _require_object(
        item.get("target_c_compilers", {}),
        f"{context}.target_c_compilers",
    )
    undeclared_compiler_targets = set(raw_target_c_compilers) - set(targets)
    if undeclared_compiler_targets:
        msg = (
            f"{context}.target_c_compilers contains undeclared targets: "
            f"{sorted(undeclared_compiler_targets)}"
        )
        raise ValueError(msg)
    target_c_compilers = {
        target_name: _require_string(
            raw_target_c_compilers[target_name],
            f"{context}.target_c_compilers.{target_name}",
        )
        for target_name in raw_target_c_compilers
    }
    if (target_compile_flags or target_c_compilers) and build_system != "cmake":
        msg = f"{context}.target_compile_flags and target_c_compilers require CMake"
        raise ValueError(msg)
    make_targets_value = item.get("make_targets", [])
    if build_system == "configure_make":
        if not configure_command_value:
            msg = f"{context}.configure_command must not be empty"
            raise ValueError(msg)
        if set(target_configurations) != set(TARGETS):
            msg = f"{context}.target_configurations must define every target"
            raise ValueError(msg)
        if not make_targets_value:
            msg = f"{context}.make_targets must not be empty"
            raise ValueError(msg)
    if build_system == "deb":
        if set(targets) != {"linux_arm64", "linux_x86_64"}:
            msg = f"{context}.deb recipes must define both Linux targets"
            raise ValueError(msg)
        if any(set(release.target_source_locators) != set(targets) for release in versions):
            msg = f"{context}.deb releases must define a source for both Linux targets"
            raise ValueError(msg)
    return LibraryRecipe(
        family=_require_string(item.get("family"), f"{context}.family"),
        source_name=_require_string(item.get("source_name"), f"{context}.source_name"),
        source_url_template=_require_string(
            item.get("source_url_template"), f"{context}.source_url_template",
        ),
        upstream_repository=_require_string(
            item.get("upstream_repository"), f"{context}.upstream_repository",
        ),
        release_limit=release_limit,
        available_stable_releases=available_stable_releases,
        releases_checked_at=_require_string(
            item.get("releases_checked_at"), f"{context}.releases_checked_at",
        ),
        license=_require_string(item.get("license"), f"{context}.license"),
        toolchain=_require_string(item.get("toolchain"), f"{context}.toolchain"),
        targets=targets,
        build_system=build_system,
        cmake_options=_require_strings(
            cmake_options_value,
            f"{context}.cmake_options",
        ),
        cmake_targets=_require_strings(
            cmake_targets_value,
            f"{context}.cmake_targets",
        ),
        configure_command=_require_strings(
            configure_command_value,
            f"{context}.configure_command",
        ),
        configure_options=_require_strings(
            configure_options_value,
            f"{context}.configure_options",
        ),
        target_configurations=target_configurations,
        target_compile_flags=target_compile_flags,
        target_c_compilers=target_c_compilers,
        make_targets=_require_strings(
            make_targets_value,
            f"{context}.make_targets",
        ),
        compile_flags=_require_strings(item.get("compile_flags"), f"{context}.compile_flags"),
        version_defines=version_defines,
        platform_defines=platform_defines,
        target_defines=target_defines,
        platform_undefines=platform_undefines,
        platform_include_headers=platform_include_headers,
        include_directories=_require_strings(
            item.get("include_directories"), f"{context}.include_directories",
        ),
        generated_files=generated_files,
        generation_commands=generation_commands,
        source_replacements=source_replacements,
        configured_replacements=configured_replacements,
        generation_tools=_require_strings(
            item.get("generation_tools"), f"{context}.generation_tools",
        ),
        artifacts=artifacts,
        symbol_markers=_require_strings(item.get("symbol_markers"), f"{context}.symbol_markers"),
        string_markers=_require_strings(item.get("string_markers"), f"{context}.string_markers"),
        versions=versions,
    )


def load_release_manifest(path: Path = RELEASE_MANIFEST) -> tuple[LibraryRecipe, ...]:
    document = _require_object(json.loads(path.read_text(encoding="utf-8")), "release manifest")
    if document.get("schema_version") != RELEASE_MANIFEST_SCHEMA_VERSION:
        msg = f"Unsupported release manifest schema version: {document.get('schema_version')}"
        raise ValueError(msg)
    libraries = document.get("libraries")
    if type(libraries) is not list or not libraries:
        msg = "release manifest libraries must be a non-empty array"
        raise ValueError(msg)
    recipes = tuple(_parse_recipe(value, index) for index, value in enumerate(libraries))
    families = [recipe.family for recipe in recipes]
    if len(set(families)) != len(families):
        msg = "release manifest contains duplicate library families"
        raise ValueError(msg)
    return recipes


def get_library_recipe(family: str) -> LibraryRecipe:
    matches = [recipe for recipe in load_release_manifest() if recipe.family == family]
    if len(matches) != 1:
        msg = f"Release manifest does not define exactly one family {family!r}"
        raise ValueError(msg)
    return matches[0]


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _download_file(source_url: str, destination: Path) -> None:
    partial = destination.with_name(f"{destination.name}.part")
    for attempt in range(len(DOWNLOAD_RETRY_DELAYS) + 1):
        partial.unlink(missing_ok=True)
        try:
            with urllib.request.urlopen(source_url) as response:
                raw_content_length = response.headers.get("Content-Length")
                expected_length = None if raw_content_length is None else int(raw_content_length)
                received_length = 0
                with partial.open("wb") as output:
                    while chunk := response.read(1024 * 1024):
                        output.write(chunk)
                        received_length += len(chunk)
            if expected_length is not None and received_length != expected_length:
                msg = (
                    f"Incomplete download from {source_url}: received "
                    f"{received_length} of {expected_length} bytes"
                )
                raise RuntimeError(msg)
            Path(partial).replace(destination)
            return
        except HTTPError as error:
            partial.unlink(missing_ok=True)
            if attempt == len(DOWNLOAD_RETRY_DELAYS):
                raise
            raw_retry_after = error.headers.get("Retry-After")
            retry_after = (
                int(raw_retry_after)
                if raw_retry_after is not None and raw_retry_after.isdecimal()
                else DOWNLOAD_RETRY_DELAYS[attempt]
            )
            time.sleep(retry_after)
        except (OSError, RuntimeError, ValueError):
            partial.unlink(missing_ok=True)
            if attempt == len(DOWNLOAD_RETRY_DELAYS):
                raise
            time.sleep(DOWNLOAD_RETRY_DELAYS[attempt])


def _download_source(recipe: LibraryRecipe, release: Release, destination: Path) -> str:
    source_url = release.source_url or recipe.source_url_template.format(
        version=release.version,
        revision=release.revision,
        source_locator=release.source_locator,
    )
    _download_file(source_url, destination)
    return source_url


def _extract_source(archive: Path, destination: Path) -> Path:
    with tarfile.open(archive, "r:*") as source:
        source.extractall(destination, filter="data")
    roots = sorted(path for path in destination.iterdir() if path.is_dir())
    if len(roots) != 1:
        msg = f"Expected one source root in {archive}, found {[path.name for path in roots]}"
        raise RuntimeError(msg)
    return roots[0]


def _replace_exact(
    path: Path,
    before: str,
    after: str,
    context: str,
) -> None:
    if not path.is_file():
        msg = f"{context} path does not exist: {path}"
        raise FileNotFoundError(msg)
    content = path.read_text(encoding="utf-8")
    actual_occurrences = content.count(before)
    if actual_occurrences != 1:
        msg = f"{context} expected exactly 1 occurrence in {path}, found {actual_occurrences}"
        raise RuntimeError(msg)
    path.write_text(content.replace(before, after), encoding="utf-8")


def _prepare_source(
    source_root: Path,
    recipe: LibraryRecipe,
    release: Release,
) -> None:
    for replacement in recipe.source_replacements:
        if release.version not in replacement.versions:
            continue
        path = source_root / replacement.path
        _replace_exact(
            path,
            replacement.before,
            replacement.after,
            f"Source replacement for {release.version}",
        )
    for generated_file in recipe.generated_files:
        destination = source_root / generated_file.destination
        if destination.is_file():
            continue
        source = source_root / generated_file.source
        if not source.is_file():
            msg = (
                f"Cannot generate {generated_file.destination}: "
                f"{generated_file.source} does not exist"
            )
            raise FileNotFoundError(msg)
        lines = source.read_text(encoding="utf-8").splitlines()
        retained = [
            line for line in lines if not line.startswith(generated_file.exclude_line_prefixes)
        ]
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text("\n".join(retained) + "\n", encoding="utf-8")
    for generation_command in recipe.generation_commands:
        destination = source_root / generation_command.destination
        if destination.is_file():
            continue
        subprocess.run(
            list(generation_command.command),
            cwd=source_root,
            check=True,
        )
        if not destination.is_file():
            msg = f"Generation command did not create {generation_command.destination}"
            raise RuntimeError(msg)


def _apply_configured_replacements(
    build_root: Path,
    recipe: LibraryRecipe,
    release: Release,
    target_name: str,
) -> None:
    for replacement in recipe.configured_replacements:
        if release.version not in replacement.versions or target_name not in replacement.targets:
            continue
        _replace_exact(
            build_root / replacement.path,
            replacement.before,
            replacement.after,
            f"Configured replacement for {release.version}/{target_name}",
        )


def _artifact_sources(source_root: Path, artifact: ArtifactRecipe) -> tuple[Path, ...]:
    required = tuple(source_root / relative for relative in artifact.required_sources)
    missing = [path for path in required if not path.is_file()]
    if missing:
        msg = (
            f"Required sources for {artifact.name} are missing: "
            f"{[str(path.relative_to(source_root)) for path in missing]}"
        )
        raise FileNotFoundError(msg)
    optional = tuple(
        path for relative in artifact.optional_sources if (path := source_root / relative).is_file()
    )
    required_glob_matches: list[Path] = []
    for pattern in artifact.required_source_globs:
        matches = sorted(path for path in source_root.glob(pattern) if path.is_file())
        if not matches:
            msg = f"Required source glob for {artifact.name} matched no files: {pattern}"
            raise FileNotFoundError(msg)
        required_glob_matches.extend(matches)
    optional_glob_matches = [
        path
        for pattern in artifact.optional_source_globs
        for path in sorted(source_root.glob(pattern))
        if path.is_file()
    ]
    sources = {
        path.relative_to(source_root): path
        for path in (
            *required,
            *optional,
            *required_glob_matches,
            *optional_glob_matches,
        )
    }
    if not sources:
        msg = f"No sources resolved for {artifact.name}"
        raise FileNotFoundError(msg)
    return tuple(sources[relative] for relative in sorted(sources))


def _run(command: list[str]) -> None:
    subprocess.run(command, check=True)


def _write_zig_wrapper(
    directory: Path,
    name: str,
    zig: Path,
    arguments: tuple[str, ...],
) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    wrapper = directory / name
    command = " ".join(shlex.quote(value) for value in (str(zig), *arguments))
    wrapper.write_text(
        f'#!/bin/sh\nexec {command} "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    return wrapper


def _normalize_windows_libtool_static_archive(build_dir: Path) -> None:
    libtool = build_dir / "libtool"
    if not libtool.is_file():
        msg = f"Autotools did not create {libtool}"
        raise FileNotFoundError(msg)
    content = libtool.read_text(encoding="utf-8")
    legacy = (
        "libext=lib",
        'old_archive_cmds="lib -OUT:\\$oldlib\\$oldobjs\\$old_deplibs"',
        'old_archive_from_new_cmds="true"',
    )
    canonical = (
        "libext=a",
        'old_archive_cmds="\\$AR \\$AR_FLAGS \\$oldlib\\$oldobjs~\\$RANLIB \\$tool_oldlib"',
        'old_archive_from_new_cmds=""',
    )
    if all(content.count(value) == 1 for value in canonical):
        return
    if not all(content.count(value) == 1 for value in legacy):
        msg = (
            "Generated Libtool is neither the supported legacy Windows archive "
            "configuration nor the canonical GNU static archive configuration"
        )
        raise RuntimeError(msg)
    for original, replacement in zip(legacy, canonical, strict=True):
        content = content.replace(original, replacement)
    libtool.write_text(content, encoding="utf-8")


def _build_archive(
    zig: Path,
    recipe: LibraryRecipe,
    release: Release,
    artifact: ArtifactRecipe,
    source_root: Path,
    target_name: str,
    output_dir: Path,
    compile_workers: int,
) -> Path:
    platform, zig_target = TARGETS[target_name]
    target_dir = output_dir / target_name
    object_dir = target_dir / "objects" / artifact.name.removesuffix(".a")
    object_dir.mkdir(parents=True, exist_ok=True)
    include_arguments = [
        argument
        for relative in recipe.include_directories
        for argument in ("-I", str(source_root / relative))
    ]
    define_arguments = [
        f"-D{define}"
        for define in (
            *recipe.platform_defines[platform],
            *recipe.target_defines[target_name],
            *recipe.version_defines.get(release.version, ()),
        )
    ]
    undefine_arguments = [f"-U{name}" for name in recipe.platform_undefines[platform]]
    forced_include_arguments = [
        argument
        for header in recipe.platform_include_headers[platform]
        for argument in ("-include", header)
    ]
    compile_units: list[tuple[Path, Path]] = []
    for source in _artifact_sources(source_root, artifact):
        relative = source.relative_to(source_root)
        object_file = object_dir / relative.with_suffix(".o")
        object_file.parent.mkdir(parents=True, exist_ok=True)
        compile_units.append((source, object_file))

    def compile_source(unit: tuple[Path, Path]) -> None:
        source, object_file = unit
        compiler = "c++" if source.suffix in {".cc", ".cpp", ".cxx"} else "cc"
        _run(
            [
                str(zig),
                compiler,
                "-target",
                zig_target,
                *recipe.compile_flags,
                *define_arguments,
                *undefine_arguments,
                *forced_include_arguments,
                *include_arguments,
                "-c",
                str(source),
                "-o",
                str(object_file),
            ],
        )

    workers = min(
        compile_workers,
        os.cpu_count() or 1,
        len(compile_units),
    )
    with ThreadPoolExecutor(max_workers=workers) as executor:
        tuple(executor.map(compile_source, compile_units))

    object_files = [object_file for _, object_file in compile_units]
    archive = target_dir / artifact.name
    _run([str(zig), "ar", "rcs", str(archive), *(str(path) for path in object_files)])
    return archive


def _build_direct_archives(
    zig: Path,
    recipe: LibraryRecipe,
    release: Release,
    source_root: Path,
    output_dir: Path,
) -> dict[str, dict[str, Path]]:
    target_workers = len(recipe.targets)
    compile_workers = max(1, BUILD_MAX_WORKERS // target_workers)
    archives: dict[str, dict[str, Path]] = {}
    for artifact in recipe.artifacts:
        # ``artifact`` is bound as a default rather than captured: the executor
        # currently joins inside this iteration, so a late-bound closure happens to
        # read the right value, but hoisting the executor out of the loop would
        # silently build every target against the last artifact.
        def build_target(target_name: str, artifact: ArtifactRecipe = artifact) -> Path:
            return _build_archive(
                zig,
                recipe,
                release,
                artifact,
                source_root,
                target_name,
                output_dir,
                compile_workers,
            )

        with ThreadPoolExecutor(max_workers=target_workers) as executor:
            built_archives = tuple(executor.map(build_target, recipe.targets))
        archives[artifact.name] = dict(zip(recipe.targets, built_archives, strict=True))
    return archives


def _build_cmake_archives(
    zig: Path,
    recipe: LibraryRecipe,
    source_root: Path,
    output_dir: Path,
) -> dict[str, dict[str, Path]]:
    build_jobs = max(1, BUILD_MAX_WORKERS // len(recipe.targets))

    def build_target(target_name: str) -> dict[str, Path]:
        platform, zig_target = TARGETS[target_name]
        build_source = output_dir / target_name / "source"
        build_dir = output_dir / target_name / "cmake"
        shutil.copytree(source_root, build_source)
        system_name = "Linux" if platform == "linux" else "Windows"
        processor = "x86_64" if target_name.endswith("x86_64") else "ARM64"
        compile_arguments = (
            *recipe.compile_flags,
            *recipe.target_compile_flags.get(target_name, ()),
            *(f"-D{define}" for define in recipe.platform_defines[platform]),
            *(f"-D{define}" for define in recipe.target_defines[target_name]),
            *(f"-U{name}" for name in recipe.platform_undefines[platform]),
            *(
                argument
                for header in recipe.platform_include_headers[platform]
                for argument in ("-include", header)
            ),
        )
        project_include = build_dir / "vdentify-toolchain.cmake"
        project_include.parent.mkdir(parents=True, exist_ok=True)
        project_include.write_text(
            "add_compile_options("
            + " ".join(json.dumps(argument) for argument in compile_arguments)
            + ")\n",
            encoding="utf-8",
        )
        environment = {
            **os.environ,
            "CC": recipe.target_c_compilers.get(
                target_name,
                f"{zig} cc -target {zig_target}",
            ),
        }
        subprocess.run(
            [
                "cmake",
                "-S",
                str(build_source),
                "-B",
                str(build_dir),
                f"-DCMAKE_SYSTEM_NAME={system_name}",
                f"-DCMAKE_SYSTEM_PROCESSOR={processor}",
                "-DCMAKE_BUILD_TYPE=Release",
                "-DCMAKE_POLICY_VERSION_MINIMUM=3.5",
                f"-DCMAKE_PROJECT_INCLUDE={project_include}",
                *recipe.cmake_options,
            ],
            check=True,
            env=environment,
        )
        build_command = ["cmake", "--build", str(build_dir)]
        if recipe.cmake_targets:
            build_command.extend(["--target", *recipe.cmake_targets])
        build_command.extend(["--parallel", str(build_jobs)])
        subprocess.run(
            build_command,
            check=True,
            env=environment,
        )
        target_dir = output_dir / target_name
        target_archives: dict[str, Path] = {}
        for artifact in recipe.artifacts:
            if artifact.built_archive_path is None:
                msg = f"CMake artifact {artifact.name} has no built_archive_path"
                raise ValueError(msg)
            built_archive = build_dir / artifact.built_archive_path
            if not built_archive.is_file():
                msg = f"CMake did not create {artifact.built_archive_path}"
                raise FileNotFoundError(msg)
            destination = target_dir / artifact.name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(built_archive, destination)
            target_archives[artifact.name] = destination
        return target_archives

    with ThreadPoolExecutor(max_workers=len(recipe.targets)) as executor:
        target_results = tuple(executor.map(build_target, recipe.targets))
    archives: dict[str, dict[str, Path]] = {artifact.name: {} for artifact in recipe.artifacts}
    for target_name, target_archives in zip(
        recipe.targets,
        target_results,
        strict=True,
    ):
        for artifact_name, archive in target_archives.items():
            archives[artifact_name][target_name] = archive
    return archives


def _build_autotools_archives(
    zig: Path,
    recipe: LibraryRecipe,
    release: Release,
    source_root: Path,
    output_dir: Path,
) -> dict[str, dict[str, Path]]:
    configure = source_root / "configure"
    if not configure.is_file():
        msg = f"Autotools configure script does not exist: {configure}"
        raise FileNotFoundError(msg)
    build_jobs = max(1, BUILD_MAX_WORKERS // len(recipe.targets))

    def build_target(target_name: str) -> dict[str, Path]:
        platform, zig_target = TARGETS[target_name]
        build_dir = output_dir / target_name / "autotools"
        build_dir.mkdir(parents=True, exist_ok=True)
        host = AUTOTOOLS_HOSTS[target_name]
        wrapper_dir = build_dir / "toolchain"
        compiler = _write_zig_wrapper(
            wrapper_dir,
            f"{host}-gcc",
            zig,
            ("cc", "-target", zig_target),
        )
        archiver = _write_zig_wrapper(
            wrapper_dir,
            f"{host}-ar",
            zig,
            ("ar",),
        )
        ranlib = _write_zig_wrapper(
            wrapper_dir,
            f"{host}-ranlib",
            zig,
            ("ranlib",),
        )
        compile_arguments = (
            *recipe.compile_flags,
            *(f"-D{define}" for define in recipe.platform_defines[platform]),
            *(f"-D{define}" for define in recipe.target_defines[target_name]),
            *(f"-U{name}" for name in recipe.platform_undefines[platform]),
            *(
                argument
                for header in recipe.platform_include_headers[platform]
                for argument in ("-include", header)
            ),
        )
        environment = {
            **os.environ,
            "AR": str(archiver),
            "CC": str(compiler),
            "CFLAGS": " ".join(compile_arguments),
            "RANLIB": str(ranlib),
        }
        subprocess.run(
            [
                str(configure),
                f"--host={host}",
                "--disable-shared",
                "--enable-static",
                *recipe.configure_options,
            ],
            cwd=build_dir,
            check=True,
            env=environment,
        )
        _apply_configured_replacements(
            build_dir,
            recipe,
            release,
            target_name,
        )
        if platform == "windows":
            _normalize_windows_libtool_static_archive(build_dir)
        subprocess.run(
            ["make", f"--jobs={build_jobs}"],
            cwd=build_dir,
            check=True,
            env=environment,
        )
        target_dir = output_dir / target_name
        target_archives: dict[str, Path] = {}
        for artifact in recipe.artifacts:
            if artifact.built_archive_path is None:
                msg = f"Autotools artifact {artifact.name} has no built_archive_path"
                raise ValueError(msg)
            built_archive = build_dir / artifact.built_archive_path
            if not built_archive.is_file():
                msg = f"Autotools did not create {artifact.built_archive_path}"
                raise FileNotFoundError(msg)
            destination = target_dir / artifact.name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(built_archive, destination)
            target_archives[artifact.name] = destination
        return target_archives

    with ThreadPoolExecutor(max_workers=len(recipe.targets)) as executor:
        target_results = tuple(executor.map(build_target, recipe.targets))
    archives: dict[str, dict[str, Path]] = {artifact.name: {} for artifact in recipe.artifacts}
    for target_name, target_archives in zip(
        recipe.targets,
        target_results,
        strict=True,
    ):
        for artifact_name, archive in target_archives.items():
            archives[artifact_name][target_name] = archive
    return archives


def _build_configure_make_archives(
    zig: Path,
    recipe: LibraryRecipe,
    release: Release,
    source_root: Path,
    output_dir: Path,
) -> dict[str, dict[str, Path]]:
    build_jobs = max(1, BUILD_MAX_WORKERS // len(recipe.targets))

    def build_target(target_name: str) -> dict[str, Path]:
        platform, zig_target = TARGETS[target_name]
        target_dir = output_dir / target_name
        build_source = target_dir / "source"
        shutil.copytree(source_root, build_source)
        compile_arguments = (
            *recipe.compile_flags,
            *(f"-D{define}" for define in recipe.platform_defines[platform]),
            *(f"-D{define}" for define in recipe.target_defines[target_name]),
            *(f"-U{name}" for name in recipe.platform_undefines[platform]),
            *(
                argument
                for header in recipe.platform_include_headers[platform]
                for argument in ("-include", header)
            ),
        )
        environment = {
            **os.environ,
            "AR": f"{zig} ar",
            "CC": f"{zig} cc -target {zig_target}",
            "CFLAGS": " ".join(compile_arguments),
            "RANLIB": f"{zig} ranlib",
        }
        configure_options = (
            release.configure_options
            if release.configure_options is not None
            else recipe.configure_options
        )
        target_configurations = {
            **recipe.target_configurations,
            **(release.target_configurations or {}),
        }
        subprocess.run(
            [
                *recipe.configure_command,
                *target_configurations[target_name],
                *configure_options,
            ],
            cwd=build_source,
            check=True,
            env=environment,
        )
        subprocess.run(
            ["make", f"--jobs={build_jobs}", *recipe.make_targets],
            cwd=build_source,
            check=True,
            env=environment,
        )
        target_archives: dict[str, Path] = {}
        for artifact in recipe.artifacts:
            if artifact.built_archive_path is None:
                msg = f"Configured artifact {artifact.name} has no built_archive_path"
                raise ValueError(msg)
            built_archive = build_source / artifact.built_archive_path
            if not built_archive.is_file():
                msg = f"Configured build did not create {artifact.built_archive_path}"
                raise FileNotFoundError(msg)
            destination = target_dir / artifact.name
            shutil.copy2(built_archive, destination)
            target_archives[artifact.name] = destination
        return target_archives

    with ThreadPoolExecutor(max_workers=len(recipe.targets)) as executor:
        target_results = tuple(executor.map(build_target, recipe.targets))
    archives: dict[str, dict[str, Path]] = {artifact.name: {} for artifact in recipe.artifacts}
    for target_name, target_archives in zip(
        recipe.targets,
        target_results,
        strict=True,
    ):
        for artifact_name, archive in target_archives.items():
            archives[artifact_name][target_name] = archive
    return archives


def _build_deb_release(
    recipe: LibraryRecipe,
    release: Release,
    work_dir: Path,
) -> BuiltRelease:
    release_dir = work_dir / recipe.family / release.version
    if release_dir.exists():
        shutil.rmtree(release_dir)
    archives: dict[str, dict[str, Path]] = {artifact.name: {} for artifact in recipe.artifacts}
    source_urls: dict[str, str] = {}
    source_digests: dict[str, str] = {}
    for target_name in recipe.targets:
        target_dir = release_dir / target_name
        target_dir.mkdir(parents=True)
        package = target_dir / "package.deb"
        source_url = recipe.source_url_template.format(
            version=release.version,
            revision=release.revision,
            source_locator=release.target_source_locators[target_name],
        )
        _download_file(source_url, package)
        source_urls[target_name] = source_url
        source_digests[target_name] = _sha256(package)
        extracted = target_dir / "extracted"
        subprocess.run(
            ["dpkg-deb", "--extract", str(package), str(extracted)],
            check=True,
        )
        for artifact in recipe.artifacts:
            if artifact.built_archive_path is not None:
                matches = [extracted / artifact.built_archive_path]
            elif artifact.built_archive_glob is not None:
                matches = sorted(extracted.glob(artifact.built_archive_glob))
            else:
                msg = f"Deb artifact {artifact.name} has no archive path or glob"
                raise ValueError(msg)
            files = [path for path in matches if path.is_file()]
            if len(files) != 1:
                msg = (
                    f"Deb artifact {artifact.name} resolved to {len(files)} files for {target_name}"
                )
                raise FileNotFoundError(msg)
            destination = target_dir / artifact.name
            shutil.copy2(files[0], destination)
            archives[artifact.name][target_name] = destination
    return BuiltRelease(
        recipe=recipe,
        release=release,
        source_url=json.dumps(source_urls, sort_keys=True, separators=(",", ":")),
        source_sha256=json.dumps(
            source_digests,
            sort_keys=True,
            separators=(",", ":"),
        ),
        archives=archives,
    )


def _build_fingerprint(
    recipe: LibraryRecipe,
    release: Release,
    zig: Path,
) -> str:
    implementation = Path(__file__).read_text(encoding="utf-8")
    implementation_start = implementation.index("def _extract_source(")
    implementation_end = implementation.index("def _build_fingerprint(")
    implementation_sha256 = hashlib.sha256(
        implementation[implementation_start:implementation_end].encode(),
    ).hexdigest()
    recipe_payload = asdict(recipe)
    del recipe_payload["versions"]
    release_payload = asdict(release)
    if release.source_url is None:
        del release_payload["source_url"]
    if release.target_configurations is None:
        del release_payload["target_configurations"]
    payload = {
        "implementation_sha256": implementation_sha256,
        "recipe": recipe_payload,
        "release": release_payload,
        "targets": TARGETS,
        "autotools_hosts": AUTOTOOLS_HOSTS,
        "zig_version": (
            "not-used"
            if recipe.build_system == "deb"
            else subprocess.run(
                [str(zig), "version"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
        ),
        "target_c_compiler_versions": {
            target_name: _target_c_compiler_version(compiler)
            for target_name, compiler in sorted(recipe.target_c_compilers.items())
        },
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def _target_c_compiler_version(compiler: str) -> str:
    result = subprocess.run(
        [compiler, "--version"],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.splitlines()[0]


def _load_cached_release(
    recipe: LibraryRecipe,
    release: Release,
    release_dir: Path,
    fingerprint: str,
) -> BuiltRelease | None:
    metadata_path = release_dir / "build-metadata.json"
    if not metadata_path.is_file():
        return None
    document = _require_object(
        json.loads(metadata_path.read_text(encoding="utf-8")),
        str(metadata_path),
    )
    cached_fingerprint = _require_string(
        document.get("fingerprint"),
        f"{metadata_path}.fingerprint",
    )
    if cached_fingerprint != fingerprint:
        return None
    source_url = _require_string(document.get("source_url"), f"{metadata_path}.source_url")
    source_sha256 = _require_string(
        document.get("source_sha256"),
        f"{metadata_path}.source_sha256",
    )
    raw_archives = _require_object(
        document.get("archives"),
        f"{metadata_path}.archives",
    )
    expected_artifacts = {artifact.name for artifact in recipe.artifacts}
    if set(raw_archives) != expected_artifacts:
        msg = f"{metadata_path}.archives does not match the artifact recipe"
        raise ValueError(msg)

    archives: dict[str, dict[str, Path]] = {}
    for artifact_name in sorted(expected_artifacts):
        raw_targets = _require_object(
            raw_archives[artifact_name],
            f"{metadata_path}.archives.{artifact_name}",
        )
        if set(raw_targets) != set(recipe.targets):
            msg = f"{metadata_path}.archives.{artifact_name} does not match the target recipe"
            raise ValueError(msg)
        archives[artifact_name] = {}
        for target_name in recipe.targets:
            raw_archive = _require_object(
                raw_targets[target_name],
                f"{metadata_path}.archives.{artifact_name}.{target_name}",
            )
            relative_path = Path(
                _require_string(
                    raw_archive.get("path"),
                    f"{metadata_path}.archives.{artifact_name}.{target_name}.path",
                ),
            )
            if relative_path.is_absolute() or ".." in relative_path.parts:
                msg = f"Cached archive path escapes {release_dir}"
                raise ValueError(msg)
            archive = release_dir / relative_path
            expected_sha256 = _require_string(
                raw_archive.get("sha256"),
                f"{metadata_path}.archives.{artifact_name}.{target_name}.sha256",
            )
            if not archive.is_file() or _sha256(archive) != expected_sha256:
                msg = f"Cached archive failed integrity verification: {archive}"
                raise RuntimeError(msg)
            archives[artifact_name][target_name] = archive
    return BuiltRelease(
        recipe=recipe,
        release=release,
        source_url=source_url,
        source_sha256=source_sha256,
        archives=archives,
    )


def _write_build_metadata(
    built: BuiltRelease,
    release_dir: Path,
    fingerprint: str,
) -> None:
    archives = {
        artifact_name: {
            target_name: {
                "path": str(archive.relative_to(release_dir)),
                "sha256": _sha256(archive),
            }
            for target_name, archive in sorted(targets.items())
        }
        for artifact_name, targets in sorted(built.archives.items())
    }
    document = {
        "fingerprint": fingerprint,
        "source_url": built.source_url,
        "source_sha256": built.source_sha256,
        "archives": archives,
    }
    metadata_path = release_dir / "build-metadata.json"
    temporary_path = metadata_path.with_suffix(".json.tmp")
    temporary_path.write_text(
        json.dumps(document, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    Path(temporary_path).replace(metadata_path)


def build_release(
    recipe: LibraryRecipe,
    release: Release,
    zig: Path,
    work_dir: Path,
) -> BuiltRelease:
    release_dir = work_dir / recipe.family / release.version
    fingerprint = _build_fingerprint(recipe, release, zig)
    cached = _load_cached_release(recipe, release, release_dir, fingerprint)
    if cached is not None:
        return cached
    if recipe.build_system == "deb":
        built = _build_deb_release(recipe, release, work_dir)
        _write_build_metadata(built, release_dir, fingerprint)
        return built
    source_archive = release_dir / "source.tar.gz"
    source_dir = release_dir / "source"
    archive_dir = release_dir / "archives"
    if release_dir.exists():
        shutil.rmtree(release_dir)
    source_dir.mkdir(parents=True)
    source_url = _download_source(recipe, release, source_archive)
    source_root = _extract_source(source_archive, source_dir)
    _prepare_source(source_root, recipe, release)

    if recipe.build_system == "autotools":
        archives = _build_autotools_archives(
            zig,
            recipe,
            release,
            source_root,
            archive_dir,
        )
    elif recipe.build_system == "cmake":
        archives = _build_cmake_archives(zig, recipe, source_root, archive_dir)
    elif recipe.build_system == "configure_make":
        archives = _build_configure_make_archives(
            zig,
            recipe,
            release,
            source_root,
            archive_dir,
        )
    else:
        archives = _build_direct_archives(
            zig,
            recipe,
            release,
            source_root,
            archive_dir,
        )
    built = BuiltRelease(
        recipe=recipe,
        release=release,
        source_url=source_url,
        source_sha256=_sha256(source_archive),
        archives=archives,
    )
    _write_build_metadata(built, release_dir, fingerprint)
    return built
