from __future__ import annotations

import json
from pathlib import Path
import subprocess

from benchmark.scripts import build_benchmarks


REPO_ROOT = Path(__file__).resolve().parents[1]
BUILDER = REPO_ROOT / "benchmark" / "scripts" / "build_benchmarks.sh"


def run(*args: object, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(BUILDER), *(str(arg) for arg in args)],
        check=check,
        capture_output=True,
        text=True,
    )


def write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value), encoding="utf-8")


def create_source_repo(path: Path) -> None:
    subprocess.run(["git", "init", "-q", str(path)], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Builder Test"], check=True)
    subprocess.run(
        ["git", "-C", str(path), "config", "user.email", "builder@example.invalid"],
        check=True,
    )
    payload = path / "payload.txt"
    payload.write_text("vulnerable\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(path), "add", "payload.txt"], check=True)
    subprocess.run(["git", "-C", str(path), "commit", "-qm", "vulnerable"], check=True)
    subprocess.run(["git", "-C", str(path), "tag", "v1"], check=True)
    payload.write_text("patched\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(path), "commit", "-qam", "patched"], check=True)
    subprocess.run(["git", "-C", str(path), "tag", "v2"], check=True)


def manifests(tmp_path: Path) -> tuple[Path, Path, Path]:
    source_repo = tmp_path / "origin"
    create_source_repo(source_repo)
    dataset = tmp_path / "dataset.json"
    profiles = tmp_path / "profiles.json"
    write_json(
        dataset,
        {
            "dataset": [
                {
                    "project": "demo",
                    "cve": "CVE-2025-1000",
                    "vuln_version": "v1",
                    "patched_version": "v2",
                    "binary_path": "out/dataset-artifact",
                },
                {
                    "project": "other",
                    "cve": "CVE-2025-2000",
                    "vuln_version": "v1",
                    "patched_version": "v2",
                    "binary_path": "out/dataset-artifact",
                },
            ]
        },
    )
    recipe = {
        "name": "copy-fixture",
        "version_regex": ".+",
        "create_directories": ["out"],
        "commands": [{"argv": ["cp", "payload.txt", "out/dataset-artifact"]}],
    }
    write_json(
        profiles,
        {
            "schema_version": 1,
            "projects": {
                "demo": {"repo": str(source_repo), "recipes": [recipe]},
                "other": {"repo": str(source_repo), "recipes": [recipe]},
            },
        },
    )
    return dataset, profiles, source_repo


def test_repeated_filters_match_dataset_rows_semantics(tmp_path: Path) -> None:
    dataset, profiles, _ = manifests(tmp_path)
    result = run(
        "--dataset",
        dataset,
        "--profiles",
        profiles,
        "--project",
        "demo",
        "--project",
        "other",
        "--cve",
        "CVE-2025-2000",
        "--list",
    )

    rows = result.stdout.splitlines()
    assert len(rows) == 1
    assert rows[0].split("\t")[:2] == ["other", "CVE-2025-2000"]


def test_typed_manifest_models_are_importable(tmp_path: Path) -> None:
    dataset, profiles, _ = manifests(tmp_path)

    dataset_model = build_benchmarks.load_model(
        dataset, "dataset manifest", build_benchmarks.DatasetManifest
    )
    profile_model = build_benchmarks.load_model(
        profiles, "build profile manifest", build_benchmarks.BuildProfileManifest
    )
    row = dataset_model.dataset[0]

    assert row.binary_path == "out/dataset-artifact"
    assert profile_model.projects[row.project].recipes[0].name == "copy-fixture"
    assert build_benchmarks.artifact_path(row) == Path("out/dataset-artifact")


def test_every_dataset_row_requires_explicit_artifact(tmp_path: Path) -> None:
    dataset, profiles, _ = manifests(tmp_path)
    payload = json.loads(dataset.read_text(encoding="utf-8"))
    del payload["dataset"][0]["binary_path"]
    write_json(dataset, payload)

    result = run(
        "--dataset", dataset,
        "--profiles", profiles,
        "--list",
        check=False,
    )

    assert result.returncode == 2
    assert "binary_path" in result.stderr
    assert "Field required" in result.stderr


def test_dataset_artifact_metadata_builds_canonical_outputs(tmp_path: Path) -> None:
    dataset, profiles, _ = manifests(tmp_path)
    binaries = tmp_path / "binaries"
    run(
        "--dataset",
        dataset,
        "--profiles",
        profiles,
        "--source-dir",
        tmp_path / "sources",
        "--binary-dir",
        binaries,
        "--project",
        "demo",
    )

    assert (binaries / "demo-CVE-2025-1000-vuln").read_text() == "vulnerable\n"
    assert (binaries / "demo-CVE-2025-1000-patched").read_text() == "patched\n"


def test_dry_run_has_no_filesystem_side_effects(tmp_path: Path) -> None:
    dataset, profiles, _ = manifests(tmp_path)
    sources = tmp_path / "sources"
    binaries = tmp_path / "binaries"
    result = run(
        "--dataset",
        dataset,
        "--profiles",
        profiles,
        "--source-dir",
        sources,
        "--binary-dir",
        binaries,
        "--project",
        "demo",
        "--dry-run",
    )

    assert "demo-CVE-2025-1000-vuln" in result.stdout
    assert not sources.exists()
    assert not binaries.exists()


def test_missing_selected_profile_fails_clearly(tmp_path: Path) -> None:
    dataset, profiles, _ = manifests(tmp_path)
    write_json(profiles, {"schema_version": 1, "projects": {}})

    result = run(
        "--dataset",
        dataset,
        "--profiles",
        profiles,
        "--project",
        "demo",
        "--list",
        check=False,
    )

    assert result.returncode == 2
    assert "missing build profile for demo" in result.stderr


def test_profile_rejects_cve_selector_field(tmp_path: Path) -> None:
    dataset, profiles, _ = manifests(tmp_path)
    payload = json.loads(profiles.read_text(encoding="utf-8"))
    payload["projects"]["demo"]["recipes"][0]["cve_regex"] = ".+"
    write_json(profiles, payload)

    result = run(
        "--dataset",
        dataset,
        "--profiles",
        profiles,
        "--project",
        "demo",
        "--list",
        check=False,
    )

    assert result.returncode == 2
    assert "cve_regex" in result.stderr
    assert "Extra inputs are not permitted" in result.stderr


def test_unknown_dataset_build_recipe_fails_clearly(tmp_path: Path) -> None:
    dataset, profiles, _ = manifests(tmp_path)
    payload = json.loads(dataset.read_text(encoding="utf-8"))
    payload["dataset"][0]["build_recipe"] = "missing-recipe"
    write_json(dataset, payload)

    result = run(
        "--dataset",
        dataset,
        "--profiles",
        profiles,
        "--project",
        "demo",
        "--list",
        check=False,
    )

    assert result.returncode == 2
    assert "no build recipe 'missing-recipe' capability" in result.stderr
