"""Tests for deterministic FLAIR catalog build helpers."""

import argparse
import io
import json
import subprocess
from dataclasses import replace
from pathlib import Path
from typing import ClassVar

import pytest

from tools.signatures import catalog
from tools.signatures import releases as release_builder
from tools.signatures.catalog import FLAIR_PROCESSOR_IDS, _remove_collision_patterns
from tools.signatures.releases import (
    ArtifactRecipe,
    GeneratedFileRecipe,
    _apply_configured_replacements,
    _artifact_sources,
    _build_cmake_archives,
    _build_configure_make_archives,
    _download_file,
    _normalize_windows_libtool_static_archive,
    _prepare_source,
    build_release,
    get_library_recipe,
    load_release_manifest,
)


def test_remove_collision_patterns_removes_complete_ambiguous_groups(tmp_path: Path):
    pattern_file = tmp_path / "library.pat"
    pattern_file.write_text(
        "A1B2.. first_pattern\nC3D4.. retained_pattern\nE5F6.. second_pattern\n",
        encoding="utf-8",
    )
    report = """\
;;; Pattern: A1B2..
;;;   first (collision)
;;; Pattern: E5F6..
;;;   second (collision)
"""

    removed = _remove_collision_patterns(pattern_file, report)

    assert removed == 2
    assert pattern_file.read_text(encoding="utf-8") == "C3D4.. retained_pattern\n"


def test_remove_collision_patterns_rejects_incomplete_report(tmp_path: Path):
    pattern_file = tmp_path / "library.pat"
    pattern_file.write_text("A1B2.. first_pattern\n", encoding="utf-8")

    with pytest.raises(RuntimeError, match="remove every reviewed collision pattern"):
        _remove_collision_patterns(
            pattern_file,
            ";;; Pattern: A1B2..\n;;; Pattern: E5F6..\n",
        )


def test_remove_collision_patterns_rejects_unknown_report(tmp_path: Path):
    pattern_file = tmp_path / "library.pat"
    pattern_file.write_text("A1B2.. first_pattern\n", encoding="utf-8")

    with pytest.raises(RuntimeError, match="Unrecognized FLAIR collision report"):
        _remove_collision_patterns(pattern_file, "sigmake failed")


def test_build_matrix_writes_complete_canonical_target_set(tmp_path: Path, monkeypatch):
    archives = {}
    for target_name in catalog.MATRIX_TARGETS:
        archive = tmp_path / f"{target_name}.a"
        archive.write_bytes(target_name.encode())
        archives[target_name] = archive
    database = tmp_path / "signatures"
    database.mkdir()
    (database / "catalog.json").write_text(
        json.dumps({"schema_version": 1, "entries": []}),
        encoding="utf-8",
    )
    monkeypatch.setattr(catalog, "DATABASE_ROOT", database)

    def fake_run_flair(**kwargs):
        produced = kwargs["output_dir"] / "library.sig"
        produced.write_bytes(kwargs["archive"].read_bytes())
        return produced

    monkeypatch.setattr(catalog, "_run_flair", fake_run_flair)
    args = argparse.Namespace(
        **archives,
        family="codec",
        artifact="libcodec.a",
        version="1.0",
        symbol_marker=["codec"],
        string_marker=["codec 1.0"],
        collision_report_dir=tmp_path / "collisions",
        toolchain="fixture-toolchain",
        source_name="fixture",
        source_url="https://example.test/codec",
        source_revision="1.0",
        source_sha256="1" * 64,
        license="MIT",
        build="fixture",
    )

    catalog.build_matrix(args)

    document = json.loads((database / "catalog.json").read_text(encoding="utf-8"))
    assert len(document["entries"]) == 4
    assert {entry["library"]["artifact"] for entry in document["entries"]} == {"libcodec.a"}
    assert {entry["path"] for entry in document["entries"]} == {
        "files/codec/1.0/linux/arm64/libcodec.sig",
        "files/codec/1.0/linux/x86_64/libcodec.sig",
        "files/codec/1.0/windows/arm64/libcodec.sig",
        "files/codec/1.0/windows/x86_64/libcodec.sig",
    }
    assert len(catalog.load_catalog(database)) == 4


def test_build_platform_matrix_writes_both_architectures(tmp_path: Path, monkeypatch):
    x86_archive = tmp_path / "x86_64.a"
    arm_archive = tmp_path / "arm64.a"
    x86_archive.write_bytes(b"x86")
    arm_archive.write_bytes(b"arm")
    database = tmp_path / "signatures"
    database.mkdir()
    (database / "catalog.json").write_text(
        json.dumps({"schema_version": 1, "entries": []}),
        encoding="utf-8",
    )
    monkeypatch.setattr(catalog, "DATABASE_ROOT", database)

    def fake_run_flair(**kwargs):
        produced = kwargs["output_dir"] / "library.sig"
        produced.write_bytes(kwargs["archive"].read_bytes())
        return produced

    monkeypatch.setattr(catalog, "_run_flair", fake_run_flair)
    args = argparse.Namespace(
        platform="linux",
        x86_64=x86_archive,
        arm64=arm_archive,
        family="runtime",
        artifact="libc.a",
        version="1.0",
        symbol_marker=["libc"],
        string_marker=["runtime"],
        collision_report_dir=tmp_path / "collisions",
        toolchain="fixture-toolchain",
        source_name="fixture",
        source_url="https://example.test/runtime",
        source_revision="1.0",
        source_sha256="1" * 64,
        license="MIT",
        build="fixture",
    )

    catalog.build_platform_matrix(args)

    candidates = catalog.load_catalog(database)
    assert len(candidates) == 2
    assert {candidate.target.architectures for candidate in candidates} == {
        ("arm",),
        ("x86",),
    }
    assert {candidate.library.target_scope for candidate in candidates} == {"linux"}


def test_flair_processor_ids_match_ida_platform_ids():
    assert FLAIR_PROCESSOR_IDS == {
        "arm": 13,
        "x86": 0,
    }


def test_release_manifest_contains_the_complete_curated_release_window():
    recipes = load_release_manifest()

    for recipe in recipes:
        assert len(recipe.versions) == min(
            recipe.release_limit,
            recipe.available_stable_releases,
        )
        assert len({release.version for release in recipe.versions}) == len(recipe.versions)


def test_release_manifest_tracks_newest_and_oldest_zlib_window_boundaries():
    recipe = get_library_recipe("zlib")

    assert recipe.versions[0].version == "1.3.2"
    assert recipe.versions[-1].version == "1.2.3.6"
    assert len(recipe.versions) == 30


def test_mbedtls_framework_releases_use_official_source_archives():
    recipe = get_library_recipe("mbedtls")
    framework_releases = [
        release for release in recipe.versions if release.version.startswith("3.6.")
    ]

    assert framework_releases
    assert all(
        release.source_locator.startswith("releases/download/")
        and release.source_locator.endswith(".tar.bz2")
        for release in framework_releases
    )


def test_ubuntu_package_recipes_use_immutable_artifact_urls():
    for family in ("libc6", "libstdc++"):
        recipe = get_library_recipe(family)
        locators = [
            locator
            for release in recipe.versions
            for locator in release.target_source_locators.values()
        ]

        assert len(locators) == 60
        assert all(
            locator.startswith("https://launchpadlibrarian.net/") and locator.endswith(".deb")
            for locator in locators
        )


def test_remove_family_removes_catalog_entries_and_files(
    tmp_path: Path,
):
    database = tmp_path / "signatures"
    removed = database / "files" / "codec" / "1.0" / "linux" / "x86_64"
    retained = database / "files" / "runtime" / "1.0" / "linux" / "x86_64"
    removed.mkdir(parents=True)
    retained.mkdir(parents=True)
    removed_signature = removed / "libcodec.sig"
    retained_signature = retained / "libruntime.sig"
    removed_signature.write_bytes(b"codec")
    retained_signature.write_bytes(b"runtime")
    entries = [
        {"library": {"family": "codec"}, "path": str(removed_signature.relative_to(database))},
        {"library": {"family": "runtime"}, "path": str(retained_signature.relative_to(database))},
    ]
    (database / "catalog.json").write_text(
        json.dumps({"schema_version": 1, "entries": entries}),
        encoding="utf-8",
    )

    catalog._remove_family(database, "codec")

    document = json.loads((database / "catalog.json").read_text(encoding="utf-8"))
    assert document["entries"] == [entries[1]]
    assert not (database / "files" / "codec").exists()
    assert retained_signature.is_file()


def test_source_generation_command_runs_only_when_output_is_missing(tmp_path: Path, monkeypatch):
    recipe = get_library_recipe("http-parser")
    (tmp_path / "http_parser.rl").write_text("machine parser;", encoding="utf-8")
    commands = []

    def fake_run(command, cwd, check):
        commands.append((command, cwd, check))
        (cwd / "http_parser.c").write_text("int parser;", encoding="utf-8")

    monkeypatch.setattr("tools.signatures.releases.subprocess.run", fake_run)

    release = recipe.versions[0]
    _prepare_source(tmp_path, recipe, release)
    _prepare_source(tmp_path, recipe, release)

    assert commands == [
        (
            ["ragel", "-s", "-G2", "http_parser.rl", "-o", "http_parser.c"],
            tmp_path,
            True,
        ),
    ]


def test_source_replacement_is_version_scoped_and_exact(tmp_path: Path):
    recipe = get_library_recipe("libtommath")
    release = next(item for item in recipe.versions if item.version == "0.42.0")
    header = tmp_path / "tommath.h"
    header.write_text(
        "#if defined(__x86_64__)\n#define MP_64BIT\n#endif\n",
        encoding="utf-8",
    )

    _prepare_source(tmp_path, recipe, release)

    assert header.read_text(encoding="utf-8").startswith(
        "#if defined(__x86_64__) && __SIZEOF_LONG__ == 8\n",
    )


def test_source_replacement_rejects_unexpected_upstream_content(tmp_path: Path):
    recipe = get_library_recipe("libtommath")
    release = next(item for item in recipe.versions if item.version == "0.42.0")
    (tmp_path / "tommath.h").write_text(
        "#if defined(UNEXPECTED_ARCHITECTURE)\n",
        encoding="utf-8",
    )

    with pytest.raises(RuntimeError, match="exactly 1 occurrence"):
        _prepare_source(tmp_path, recipe, release)


def test_openssl_recipe_covers_requested_release_range():
    recipe = get_library_recipe("openssl")
    assert recipe.versions[0].version == "4.0.3"
    assert recipe.versions[-1].version == "1.0.1e"
    assert recipe.configure_options == ("no-shared", "no-tests", "no-module", "no-asm")
    assert recipe.target_configurations["linux_arm64"] == ("linux-generic64",)
    assert recipe.target_configurations["windows_arm64"] == ("mingw64",)
    legacy = next(item for item in recipe.versions if item.version == "1.0.2u")
    assert legacy.configure_options == ("no-shared", "no-asm")
    preserved = next(item for item in recipe.versions if item.version == "4.0.1")
    assert preserved.target_configurations == {"linux_arm64": ("linux-aarch64",)}
    assert (
        next(item for item in recipe.versions if item.version == "3.0.16").target_configurations
        is None
    )
    missing_release_archive = next(item for item in recipe.versions if item.version == "3.0.6")
    assert missing_release_archive.source_url == (
        "https://codeload.github.com/openssl/openssl/tar.gz/refs/tags/openssl-3.0.6"
    )
    missing_patch_archive = next(item for item in recipe.versions if item.version == "1.1.1r")
    assert missing_patch_archive.source_url == (
        "https://codeload.github.com/openssl/openssl/tar.gz/refs/tags/OpenSSL_1_1_1r"
    )


def test_release_source_url_override_is_used(tmp_path: Path, monkeypatch):
    recipe = get_library_recipe("openssl")
    release = next(item for item in recipe.versions if item.version == "3.0.6")
    downloaded = []

    monkeypatch.setattr(
        release_builder,
        "_download_file",
        lambda url, destination: downloaded.append(url),
    )

    assert release_builder._download_source(recipe, release, tmp_path / "source.tar.gz") == (
        release.source_url
    )
    assert downloaded == [release.source_url]


def test_configure_make_build_uses_release_configure_options(tmp_path: Path, monkeypatch):
    recipe = get_library_recipe("openssl")
    recipe = replace(
        recipe,
        targets=("linux_x86_64",),
        target_configurations={"linux_x86_64": ("linux-x86_64",)},
    )
    release = replace(
        next(item for item in recipe.versions if item.version == "1.0.2u"),
        target_configurations={"linux_x86_64": ("linux-generic64",)},
    )
    source_root = tmp_path / "source"
    source_root.mkdir()
    commands = []

    def fake_run(command, *, cwd, check, env):
        commands.append(command)
        if command[0] == "make":
            for artifact in recipe.artifacts:
                (Path(cwd) / artifact.built_archive_path).write_bytes(b"archive")
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(release_builder.subprocess, "run", fake_run)
    archives = _build_configure_make_archives(
        Path("zig"), recipe, release, source_root, tmp_path / "archives",
    )

    assert commands[0] == ["perl", "Configure", "linux-generic64", "no-shared", "no-asm"]
    assert set(archives) == {"libcrypto.a", "libssl.a"}


def test_openssl_backports_the_upstream_mingw_udp_reset_definition(
    tmp_path: Path,
):
    recipe = get_library_recipe("openssl")
    release = next(item for item in recipe.versions if item.version == "3.6.1")
    replacement = next(
        item for item in recipe.source_replacements if item.path == "ssl/quic/quic_reactor.c"
    )
    source = tmp_path / replacement.path
    source.parent.mkdir(parents=True)
    source.write_text(replacement.before, encoding="utf-8")

    _prepare_source(tmp_path, recipe, release)

    assert source.read_text(encoding="utf-8") == replacement.after
    assert "#define SIO_UDP_NETRESET _WSAIOW(IOC_VENDOR, 15)" in replacement.after
    assert replacement.versions == ("3.6.1", "3.5.5")


def test_mbedtls_uses_project_option_to_keep_warnings_non_fatal():
    recipe = get_library_recipe("mbedtls")

    assert "-DMBEDTLS_FATAL_WARNINGS=OFF" in recipe.cmake_options


def test_mbedtls_materializes_missing_driver_wrapper_from_upstream_template():
    recipe = get_library_recipe("mbedtls")

    assert recipe.generated_files == (
        GeneratedFileRecipe(
            destination="library/psa_crypto_driver_wrappers.c",
            source="scripts/data_files/driver_templates/psa_crypto_driver_wrappers.c.jinja",
            exclude_line_prefixes=(),
        ),
    )


def test_libsodium_armcrypto_replacement_is_scoped_to_affected_target(
    tmp_path: Path,
):
    recipe = get_library_recipe("libsodium")
    release = next(item for item in recipe.versions if item.version == "1.0.19")
    makefile = tmp_path / "src" / "libsodium" / "Makefile"
    makefile.parent.mkdir(parents=True)
    makefile.write_text(
        "libarmcrypto_la_CPPFLAGS = $(libsodium_la_CPPFLAGS) \\\n\t\n",
        encoding="utf-8",
    )

    _apply_configured_replacements(
        tmp_path,
        recipe,
        release,
        "linux_arm64",
    )

    assert makefile.read_text(encoding="utf-8").endswith(
        "\t-Xclang -target-feature -Xclang +crypto -Xclang -target-feature -Xclang +aes\n",
    )


def test_libsodium_blake2b_alignment_uses_upstream_fixed_declaration(
    tmp_path: Path,
):
    recipe = get_library_recipe("libsodium")
    release = next(item for item in recipe.versions if item.version == "1.0.12")
    header = tmp_path / "src" / "libsodium" / "include" / "sodium" / "crypto_generichash_blake2b.h"
    header.parent.mkdir(parents=True)
    header.write_text(
        "typedef CRYPTO_ALIGN(64) struct crypto_generichash_blake2b_state {\n",
        encoding="utf-8",
    )

    _prepare_source(tmp_path, recipe, release)

    assert header.read_text(encoding="utf-8") == (
        "typedef struct CRYPTO_ALIGN(64) crypto_generichash_blake2b_state {\n"
    )


def test_libsodium_internal_blake2_alignment_uses_upstream_fixed_declaration(
    tmp_path: Path,
):
    recipe = get_library_recipe("libsodium")
    release = next(item for item in recipe.versions if item.version == "0.4.4")
    header = tmp_path / "src" / "libsodium" / "crypto_generichash" / "blake2" / "ref" / "blake2.h"
    header.parent.mkdir(parents=True)
    header.write_text(
        "ALIGN( 64 ) typedef struct __blake2s_state\nALIGN( 64 ) typedef struct __blake2b_state\n",
        encoding="utf-8",
    )
    public_header = (
        tmp_path / "src" / "libsodium" / "include" / "sodium" / "crypto_generichash_blake2b.h"
    )
    public_header.parent.mkdir(parents=True)
    public_header.write_text(
        "CRYPTO_ALIGN(64) typedef struct crypto_generichash_blake2b_state {\n",
        encoding="utf-8",
    )

    _prepare_source(tmp_path, recipe, release)

    assert header.read_text(encoding="utf-8") == (
        "typedef struct ALIGN( 64 ) __blake2s_state\ntypedef struct ALIGN( 64 ) __blake2b_state\n"
    )


def test_libsodium_windows_mutex_precedes_false_positive_pthread_probe(
    tmp_path: Path,
):
    recipe = get_library_recipe("libsodium")
    release = next(item for item in recipe.versions if item.version == "1.0.11")
    public_header = (
        tmp_path / "src" / "libsodium" / "include" / "sodium" / "crypto_generichash_blake2b.h"
    )
    public_header.parent.mkdir(parents=True)
    public_header.write_text(
        "typedef CRYPTO_ALIGN(64) struct crypto_generichash_blake2b_state {\n",
        encoding="utf-8",
    )
    core = tmp_path / "src" / "libsodium" / "sodium" / "core.c"
    core.parent.mkdir(parents=True)
    core.write_text(
        "#ifdef HAVE_PTHREAD\n"
        "# include <pthread.h>\n"
        "#elif defined(_WIN32)\n"
        "# include <windows.h>\n"
        "#endif\n"
        "#if defined(HAVE_PTHREAD) && !defined(__EMSCRIPTEN__)\n",
        encoding="utf-8",
    )

    _prepare_source(tmp_path, recipe, release)

    assert core.read_text(encoding="utf-8") == (
        "#ifdef _WIN32\n"
        "# include <windows.h>\n"
        "#elif defined(HAVE_PTHREAD)\n"
        "# include <pthread.h>\n"
        "#endif\n"
        "#if defined(HAVE_PTHREAD) && !defined(__EMSCRIPTEN__) "
        "&& !defined(_WIN32)\n"
    )


def test_download_file_rejects_truncated_responses_atomically(
    tmp_path: Path,
    monkeypatch,
):
    class TruncatedResponse(io.BytesIO):
        headers: ClassVar[dict[str, str]] = {"Content-Length": "8"}

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            self.close()

    destination = tmp_path / "source.tar.gz"
    destination.write_bytes(b"existing")
    monkeypatch.setattr(
        "tools.signatures.releases.urllib.request.urlopen",
        lambda url: TruncatedResponse(b"short"),
    )
    monkeypatch.setattr("tools.signatures.releases.time.sleep", lambda seconds: None)

    with pytest.raises(RuntimeError, match="Incomplete download"):
        _download_file("https://example.test/source.tar.gz", destination)

    assert destination.read_bytes() == b"existing"
    assert not (tmp_path / "source.tar.gz.part").exists()


def test_build_release_reuses_only_hash_verified_complete_archives(
    tmp_path: Path,
    monkeypatch,
):
    recipe = get_library_recipe("bearssl")
    release = recipe.versions[0]
    build_calls = 0

    def fake_download_source(recipe, release, destination):
        destination.write_bytes(b"source")
        return "https://example.test/source.tar.gz"

    def fake_extract_source(archive, destination):
        source_root = destination / "source"
        source_root.mkdir()
        return source_root

    def fake_build_direct_archives(
        zig,
        recipe,
        release,
        source_root,
        output_dir,
    ):
        nonlocal build_calls
        build_calls += 1
        archives = {recipe.artifacts[0].name: {}}
        for target_name in recipe.targets:
            archive = output_dir / target_name / recipe.artifacts[0].name
            archive.parent.mkdir(parents=True)
            archive.write_bytes(target_name.encode())
            archives[recipe.artifacts[0].name][target_name] = archive
        return archives

    monkeypatch.setattr("tools.signatures.releases._build_fingerprint", lambda *args: "1" * 64)
    monkeypatch.setattr("tools.signatures.releases._download_source", fake_download_source)
    monkeypatch.setattr("tools.signatures.releases._extract_source", fake_extract_source)
    monkeypatch.setattr("tools.signatures.releases._prepare_source", lambda *args: None)
    monkeypatch.setattr(
        "tools.signatures.releases._build_direct_archives",
        fake_build_direct_archives,
    )

    first = build_release(recipe, release, tmp_path / "zig", tmp_path / "work")
    second = build_release(recipe, release, tmp_path / "zig", tmp_path / "work")

    assert build_calls == 1
    assert second.source_sha256 == first.source_sha256
    assert second.archives == first.archives

    corrupted = next(iter(next(iter(second.archives.values())).values()))
    corrupted.write_bytes(b"corrupted")
    with pytest.raises(RuntimeError, match="failed integrity verification"):
        build_release(recipe, release, tmp_path / "zig", tmp_path / "work")


def test_artifact_sources_resolve_required_globs_without_duplicates(tmp_path: Path):
    source = tmp_path / "src" / "library.c"
    source.parent.mkdir()
    source.write_text("int library(void);", encoding="utf-8")
    recipe = ArtifactRecipe(
        name="libfixture.a",
        required_sources=("src/library.c",),
        optional_sources=(),
        required_source_globs=("src/*.c",),
        optional_source_globs=(),
        built_archive_path=None,
        built_archive_glob=None,
    )

    assert _artifact_sources(tmp_path, recipe) == (source,)


def test_artifact_sources_reject_empty_artifact(tmp_path: Path):
    recipe = ArtifactRecipe(
        name="libfixture.a",
        required_sources=(),
        optional_sources=(),
        required_source_globs=(),
        optional_source_globs=(),
        built_archive_path=None,
        built_archive_glob=None,
    )

    with pytest.raises(FileNotFoundError, match="No sources resolved"):
        _artifact_sources(tmp_path, recipe)


def test_artifact_sources_reject_unmatched_required_glob(tmp_path: Path):
    recipe = ArtifactRecipe(
        name="libfixture.a",
        required_sources=(),
        optional_sources=(),
        required_source_globs=("src/*.c",),
        optional_source_globs=(),
        built_archive_path=None,
        built_archive_glob=None,
    )

    with pytest.raises(FileNotFoundError, match="matched no files"):
        _artifact_sources(tmp_path, recipe)


def test_cmake_build_supports_projects_with_legacy_policy_versions(tmp_path: Path, monkeypatch):
    recipe = replace(get_library_recipe("mbedtls"), cmake_targets=("mbedtls",))
    commands: list[list[str]] = []
    environments: list[dict[str, str]] = []
    source_root = tmp_path / "source"
    source_root.mkdir()
    (source_root / "source-marker").write_text("source", encoding="utf-8")

    def fake_run(command, **kwargs):
        commands.append(command)
        environments.append(kwargs["env"])
        if command[1] == "--build":
            build_dir = Path(command[2])
            for artifact in recipe.artifacts:
                assert artifact.built_archive_path is not None
                built_archive = build_dir / artifact.built_archive_path
                built_archive.parent.mkdir(parents=True, exist_ok=True)
                built_archive.write_bytes(b"archive")

    monkeypatch.setattr("tools.signatures.releases.subprocess.run", fake_run)

    archives = _build_cmake_archives(
        tmp_path / "zig",
        recipe,
        source_root,
        tmp_path / "output",
    )

    configure_commands = [command for command in commands if command[1] == "-S"]
    build_commands = [command for command in commands if command[1] == "--build"]
    assert len(configure_commands) == 4
    assert len(build_commands) == 4
    assert all(command[3:5] == ["--target", "mbedtls"] for command in build_commands)
    assert all("-DCMAKE_POLICY_VERSION_MINIMUM=3.5" in command for command in configure_commands)
    assert len({command[2] for command in configure_commands}) == 4
    assert all((Path(command[2]) / "source-marker").is_file() for command in configure_commands)
    project_include = tmp_path / "output" / "windows_arm64" / "cmake" / "vdentify-toolchain.cmake"
    assert "_MSC_VER" not in project_include.read_text(encoding="utf-8")
    assert '"-include"' in project_include.read_text(encoding="utf-8")
    assert '"sys/time.h"' in project_include.read_text(encoding="utf-8")
    assert all("CFLAGS" not in environment for environment in environments)
    assert set(archives) == {
        "libmbedcrypto.a",
        "libmbedtls.a",
        "libmbedx509.a",
    }


def test_xz_windows_x64_recipe_uses_mingw_with_matching_flags():
    recipe = get_library_recipe("xz")

    assert recipe.target_c_compilers == {
        "windows_x86_64": "x86_64-w64-mingw32-gcc",
    }
    assert recipe.target_compile_flags["windows_x86_64"] == (
        "-O1",
        "-fno-lto",
        "-fno-omit-frame-pointer",
        "-std=gnu11",
        "-UNDEBUG",
    )


def test_cmake_build_honors_target_compiler_and_compile_flags(tmp_path: Path, monkeypatch):
    recipe = replace(get_library_recipe("xz"), targets=("windows_x86_64",))
    source_root = tmp_path / "source"
    source_root.mkdir()
    (source_root / "source-marker").write_text("source", encoding="utf-8")
    calls: list[tuple[list[str], dict[str, str]]] = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs["env"]))
        if command[1] == "--build":
            (Path(command[2]) / "liblzma.a").write_bytes(b"archive")
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr("tools.signatures.releases.subprocess.run", fake_run)

    archives = _build_cmake_archives(
        tmp_path / "zig",
        recipe,
        source_root,
        tmp_path / "output",
    )

    assert calls[0][1]["CC"] == "x86_64-w64-mingw32-gcc"
    project_include = tmp_path / "output" / "windows_x86_64" / "cmake" / "vdentify-toolchain.cmake"
    flags = project_include.read_text(encoding="utf-8")
    assert '"-O1"' in flags
    assert '"-O1"' in flags
    assert '"-fno-omit-frame-pointer"' in flags
    assert '"-std=gnu11"' in flags
    assert '"-UNDEBUG"' in flags
    assert archives["liblzma.a"]["windows_x86_64"].read_bytes() == b"archive"


def test_matrix_entry_records_target_specific_toolchain(tmp_path: Path, monkeypatch):
    archive = tmp_path / "liblzma.a"
    archive.write_bytes(b"MinGW archive")
    args = argparse.Namespace(
        family="xz",
        artifact="liblzma.a",
        version="5.8.1",
        symbol_marker=["lzma_stream_encoder"],
        string_marker=["liblzma"],
        collision_report_dir=tmp_path / "collisions",
        toolchain="zig-0.13.0",
        target_toolchains={"windows_x86_64": "mingw-gcc-13.0.0"},
        target_builds={"windows_x86_64": "target compiler=x86_64-w64-mingw32-gcc"},
        source_name="XZ Utils",
        source_url="https://example.test/xz.tar.gz",
        source_revision="v5.8.1",
        source_sha256="1" * 64,
        license="0BSD",
        build="cmake static archive",
    )

    def fake_run_flair(**kwargs):
        produced = kwargs["output_dir"] / "library.sig"
        produced.write_bytes(b"MinGW signature")
        return produced

    monkeypatch.setattr(catalog, "_run_flair", fake_run_flair)

    entry = catalog._matrix_entry(
        args, tmp_path / "signatures", "windows_x86_64", archive, "windows"
    )

    assert entry["id"].startswith("mingw-gcc-13.0.0:")
    assert "target compiler=x86_64-w64-mingw32-gcc" in entry["source"]["build"]


def test_windows_autotools_uses_gnu_static_archive_tools(tmp_path: Path):
    libtool = tmp_path / "libtool"
    libtool.write_text(
        'libext=lib\nold_archive_cmds="lib -OUT:\\$oldlib\\$oldobjs\\$old_deplibs"\nold_archive_from_new_cmds="true"'
        "\n",
        encoding="utf-8",
    )

    _normalize_windows_libtool_static_archive(tmp_path)

    assert libtool.read_text(encoding="utf-8") == (
        "libext=a\n"
        'old_archive_cmds="\\$AR \\$AR_FLAGS \\$oldlib\\$oldobjs'
        '~\\$RANLIB \\$tool_oldlib"\n'
        'old_archive_from_new_cmds=""\n'
    )


def test_windows_autotools_preserves_canonical_gnu_static_archive_tools(
    tmp_path: Path,
):
    content = (
        "libext=a\n"
        'old_archive_cmds="\\$AR \\$AR_FLAGS \\$oldlib\\$oldobjs'
        '~\\$RANLIB \\$tool_oldlib"\n'
        'old_archive_from_new_cmds=""\n'
    )
    libtool = tmp_path / "libtool"
    libtool.write_text(content, encoding="utf-8")

    _normalize_windows_libtool_static_archive(tmp_path)

    assert libtool.read_text(encoding="utf-8") == content
