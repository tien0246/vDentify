#!/usr/bin/env python3
"""Build benchmark binaries from typed dataset and build-profile manifests."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import subprocess
import sys
from typing import Annotated, Literal, Sequence, TypeVar

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError
from pydantic import field_validator, model_validator


class ConfigError(ValueError):
    """Raised when either manifest cannot define a valid build."""


StrictText = Annotated[str, StringConstraints(min_length=1, strict=True)]
Arguments = Annotated[list[StrictText], Field(min_length=1)]
Recipes = Annotated[list["Recipe"], Field(min_length=1)]
ModelT = TypeVar("ModelT", bound=BaseModel)


def validate_relative_path(value: str) -> str:
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts or "\x00" in value:
        raise ValueError("must be a relative path without '..' or NUL bytes")
    return value


def validate_identifier(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", value):
        raise ValueError("must be a safe identifier")
    return value


class DatasetEntry(BaseModel):
    model_config = ConfigDict(extra="allow", strict=True)

    project: StrictText
    cve: StrictText
    vuln_version: StrictText
    patched_version: StrictText
    build_recipe: StrictText | None = None
    binary_path: StrictText

    @field_validator("project")
    @classmethod
    def project_is_safe(cls, value: str) -> str:
        return validate_identifier(value)

    @field_validator("cve")
    @classmethod
    def cve_is_canonical(cls, value: str) -> str:
        if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]+", value):
            raise ValueError("must use canonical CVE-YYYY-NNNN form")
        return value

    @field_validator("vuln_version", "patched_version")
    @classmethod
    def revision_is_safe(cls, value: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/+~-]*", value):
            raise ValueError("must be a safe Git revision")
        return value

    @field_validator("binary_path")
    @classmethod
    def artifact_path_is_safe(cls, value: str) -> str:
        return validate_relative_path(value)


class DatasetManifest(BaseModel):
    model_config = ConfigDict(extra="allow", strict=True)

    dataset: list[DatasetEntry]

    @model_validator(mode="after")
    def identities_are_unique(self) -> DatasetManifest:
        identities: set[tuple[str, str]] = set()
        for row in self.dataset:
            identity = (row.project, row.cve)
            if identity in identities:
                raise ValueError(f"duplicate dataset identity: {row.project}/{row.cve}")
            identities.add(identity)
        return self


class BuildCommand(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    argv: Arguments
    cwd: StrictText = "."

    @field_validator("cwd")
    @classmethod
    def cwd_is_safe(cls, value: str) -> str:
        return validate_relative_path(value)

    @model_validator(mode="after")
    def command_is_safe(self) -> BuildCommand:
        if self.argv[0].startswith("-"):
            raise ValueError("argv[0] cannot start with '-'")
        for argument in self.argv:
            remainder = argument.replace("{jobs}", "")
            if "\x00" in argument:
                raise ValueError("argv cannot contain NUL bytes")
            if "{" in remainder or "}" in remainder:
                raise ValueError(f"unsupported placeholder in argument: {argument!r}")
        return self


class Recipe(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    name: StrictText
    version_regex: StrictText
    create_directories: list[StrictText] = Field(default_factory=list)
    commands: Annotated[list[BuildCommand], Field(min_length=1)]

    @field_validator("version_regex")
    @classmethod
    def regex_is_valid(cls, value: str) -> str:
        try:
            re.compile(value)
        except re.error as exc:
            raise ValueError(f"invalid regular expression: {exc}") from exc
        return value

    @field_validator("create_directories")
    @classmethod
    def directories_are_safe(cls, values: list[str]) -> list[str]:
        return [validate_relative_path(value) for value in values]


class ProjectProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    repo: StrictText
    recipes: Recipes

    @field_validator("repo")
    @classmethod
    def repo_is_safe(cls, value: str) -> str:
        if value.startswith("-") or "\x00" in value or "\n" in value or "\r" in value:
            raise ValueError("must not start with '-' or contain control characters")
        return value

    @model_validator(mode="after")
    def recipe_names_are_unique(self) -> ProjectProfile:
        names = [recipe.name for recipe in self.recipes]
        if len(names) != len(set(names)):
            raise ValueError("recipe names must be unique within a project")
        return self


class BuildProfileManifest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    schema_version: Literal[1]
    projects: dict[StrictText, ProjectProfile]

    @field_validator("projects")
    @classmethod
    def project_names_are_safe(
        cls, projects: dict[str, ProjectProfile]
    ) -> dict[str, ProjectProfile]:
        for project in projects:
            validate_identifier(project)
        return projects


@dataclass(frozen=True)
class BuildTask:
    row: DatasetEntry
    profile: ProjectProfile
    vuln_recipe: Recipe
    patched_recipe: Recipe


def load_model(path: Path, label: str, model_type: type[ModelT]) -> ModelT:
    try:
        payload = path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise ConfigError(f"{label} not found: {path}") from exc
    except OSError as exc:
        raise ConfigError(f"cannot read {label} {path}: {exc}") from exc
    try:
        return model_type.model_validate_json(payload)
    except ValidationError as exc:
        raise ConfigError(f"invalid {label} {path}:\n{exc}") from exc


def resolve_recipe(profile: ProjectProfile, row: DatasetEntry, version: str) -> Recipe:
    matches = [
        recipe
        for recipe in profile.recipes
        if re.fullmatch(recipe.version_regex, version)
        and (row.build_recipe is None or recipe.name == row.build_recipe)
    ]
    requested = f" recipe {row.build_recipe!r}" if row.build_recipe is not None else ""
    if not matches:
        raise ConfigError(
            f"no build{requested} capability for {row.project}/{row.cve} version {version!r}"
        )
    if len(matches) > 1:
        names = ", ".join(recipe.name for recipe in matches)
        raise ConfigError(
            f"ambiguous build capabilities for {row.project}/{row.cve} version {version!r}: "
            f"{names}; set dataset build_recipe"
        )
    return matches[0]


def artifact_path(row: DatasetEntry) -> Path:
    return Path(row.binary_path)


def render_command(argv: list[str], jobs: int) -> list[str]:
    return [argument.replace("{jobs}", str(jobs)) for argument in argv]


def print_command(argv: list[str], cwd: Path | None = None) -> None:
    prefix = f"(cd {shlex.quote(str(cwd))} && " if cwd is not None else ""
    suffix = ")" if cwd is not None else ""
    print(f"[cmd] {prefix}{shlex.join(argv)}{suffix}")


def run(argv: list[str], *, cwd: Path | None = None, dry_run: bool = False) -> None:
    print_command(argv, cwd)
    if not dry_run:
        subprocess.run(argv, cwd=cwd, check=True)


def ensure_source(repo: str, source: Path, dry_run: bool) -> None:
    if source.exists():
        if not (source / ".git").exists():
            raise ConfigError(f"source directory exists but is not a Git repository: {source}")
        return
    run(["git", "clone", "--quiet", "--", repo, str(source)], dry_run=dry_run)


def build_version(
    *,
    row: DatasetEntry,
    version: str,
    variant: str,
    recipe: Recipe,
    source: Path,
    binary_dir: Path,
    jobs: int,
    dry_run: bool,
) -> None:
    run(["git", "checkout", "--force", version], cwd=source, dry_run=dry_run)
    run(["git", "clean", "-fdx", "-q"], cwd=source, dry_run=dry_run)
    for directory in recipe.create_directories:
        target = source / directory
        print(f"[mkdir] {target}")
        if not dry_run:
            target.mkdir(parents=True, exist_ok=True)
    for command in recipe.commands:
        cwd = source / command.cwd
        if not dry_run and not cwd.is_dir():
            raise ConfigError(
                f"build command directory does not exist for {row.project}/{row.cve}: {cwd}"
            )
        run(render_command(command.argv, jobs), cwd=cwd, dry_run=dry_run)

    built_binary = source / artifact_path(row)
    output = binary_dir / f"{row.project}-{row.cve}-{variant}"
    if dry_run:
        print(f"[copy] {built_binary} -> {output}")
        return
    if not built_binary.is_file():
        raise ConfigError(
            f"built binary not found for {row.project}/{row.cve} ({recipe.name}): "
            f"{built_binary}"
        )
    shutil.copy2(built_binary, output)
    print(f"[ok] {output} ({output.stat().st_size} bytes)")


def parse_args(benchmark_dir: Path, argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build benchmark binaries from manifests")
    parser.add_argument("--dataset", type=Path, default=benchmark_dir / "dataset.json")
    parser.add_argument("--profiles", type=Path, default=benchmark_dir / "build_profiles.json")
    parser.add_argument("--source-dir", type=Path, default=Path("/tmp/benchmark_src"))
    parser.add_argument("--binary-dir", type=Path, default=benchmark_dir / "binaries")
    parser.add_argument("--project", action="append", default=[])
    parser.add_argument("--cve", action="append", default=[])
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--list", action="store_true", help="list selected dataset rows")
    modes.add_argument("--dry-run", action="store_true", help="print build actions without executing")
    args = parser.parse_args(argv)
    if args.jobs < 1:
        parser.error("--jobs must be at least 1")
    return args


def main(argv: Sequence[str] | None = None) -> int:
    benchmark_dir = Path(__file__).resolve().parent.parent
    args = parse_args(benchmark_dir, argv)
    dataset = load_model(args.dataset, "dataset manifest", DatasetManifest)
    profiles = load_model(args.profiles, "build profile manifest", BuildProfileManifest)
    project_filters = set(args.project)
    cve_filters = set(args.cve)
    selected = [
        row
        for row in dataset.dataset
        if (not project_filters or row.project in project_filters)
        and (not cve_filters or row.cve in cve_filters)
    ]

    tasks: list[BuildTask] = []
    for row in selected:
        profile = profiles.projects.get(row.project)
        if profile is None:
            raise ConfigError(f"missing build profile for {row.project} (required by {row.cve})")
        tasks.append(
            BuildTask(
                row=row,
                profile=profile,
                vuln_recipe=resolve_recipe(profile, row, row.vuln_version),
                patched_recipe=resolve_recipe(profile, row, row.patched_version),
            )
        )

    if args.list:
        for task in tasks:
            row = task.row
            vuln_output = args.binary_dir / f"{row.project}-{row.cve}-vuln"
            patched_output = args.binary_dir / f"{row.project}-{row.cve}-patched"
            print(
                "\t".join(
                    (
                        row.project,
                        row.cve,
                        row.vuln_version,
                        row.patched_version,
                        str(vuln_output),
                        str(patched_output),
                    )
                )
            )
        return 0

    if not args.dry_run:
        args.source_dir.mkdir(parents=True, exist_ok=True)
        args.binary_dir.mkdir(parents=True, exist_ok=True)
    for task in tasks:
        row = task.row
        print(f"[build] {row.project}/{row.cve}: {row.vuln_version} -> {row.patched_version}")
        source = args.source_dir / row.project
        ensure_source(task.profile.repo, source, args.dry_run)
        build_version(
            row=row,
            version=row.vuln_version,
            variant="vuln",
            recipe=task.vuln_recipe,
            source=source,
            binary_dir=args.binary_dir,
            jobs=args.jobs,
            dry_run=args.dry_run,
        )
        build_version(
            row=row,
            version=row.patched_version,
            variant="patched",
            recipe=task.patched_recipe,
            source=source,
            binary_dir=args.binary_dir,
            jobs=args.jobs,
            dry_run=args.dry_run,
        )
    print(f"[done] built {len(tasks)} benchmark entr{'y' if len(tasks) == 1 else 'ies'}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(2)
    except subprocess.CalledProcessError as exc:
        print(
            f"error: command failed with exit code {exc.returncode}: {shlex.join(exc.cmd)}",
            file=sys.stderr,
        )
        raise SystemExit(exc.returncode or 1)
