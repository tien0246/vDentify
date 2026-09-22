"""Docker-based preprocessing orchestration.

Extracted from ``vdentify.cli`` — runs the Docker preprocessing container
and starts MCP servers via docker-compose.
"""

import hashlib
import logging
import os
import shutil
import subprocess
import uuid
from pathlib import Path

from vdentify.preprocessing.artifacts import PreprocessingArtifacts
from vdentify.preprocessing.cache import is_cached, write_cache_manifest

logger = logging.getLogger("vdentify")
PREPROCESSOR_PLATFORM = "linux/amd64"
PREPROCESS_OUTPUT_LABEL = "com.vdentify.preprocess.output"
CONTAINER_SIGNATURE_DATABASE_ROOT = Path("/data/signatures")
SIGNATURE_DATABASE_ROOT = Path(__file__).resolve().parents[3] / "signatures"
MCP_START_TIMEOUT_SECONDS = 600


def _output_excerpt(output: str, limit: int = 4000) -> str:
    """Preserve command context and the trailing exception within a bounded log."""
    if len(output) <= limit:
        return output
    head_size = limit // 4
    return f"{output[:head_size]}\n... output truncated ...\n{output[-(limit - head_size):]}"


def _remove_stale_artifacts(output_dir: Path) -> None:
    """Remove artifacts owned by a previous preprocessing pair."""
    for directory in ("inputs", "codeql-db", ".work", "vuln", "patched"):
        shutil.rmtree(output_dir / directory, ignore_errors=True)
    for artifact in (output_dir / "diff.BinDiff", output_dir / ".cache_manifest.json"):
        artifact.unlink(missing_ok=True)


def _docker_image_id(docker_image: str) -> str:
    """Return the content ID of the image that will run, or ``""`` if unknown.

    An unknown ID is recorded as the empty string rather than raised on: the
    caller may legitimately have no daemon yet, and refusing to compute a cache
    key would turn a missing optimisation into a failed run. It still differs
    from any real ID, so it cannot make a stale artifact look fresh.
    """
    try:
        result = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", docker_image],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    if result.returncode != 0:
        return ""
    return result.stdout.strip()


def _signature_database_hash(root: Path) -> str:
    digest = hashlib.sha256()
    files = sorted(
        path
        for path in root.rglob("*")
        if path.is_file()
        and (path.suffix.casefold() == ".sig" or path.name == "catalog.json")
    )
    if not any(path.suffix.casefold() == ".sig" for path in files):
        msg = f"Signature database contains no .sig files: {root}"
        raise ValueError(msg)
    for path in files:
        digest.update(path.relative_to(root).as_posix().encode("utf-8"))
        digest.update(b"\0")
        with path.open("rb") as source:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(chunk)
        digest.update(b"\0")
    return f"sha256:{digest.hexdigest()}"


def run_preprocessing(
    before_path: Path,
    after_path: Path,
    output_dir: Path,
    docker_image: str = "vdentify-preprocessor",
    skip_docker: bool = False,
    force: bool = False,
) -> None:
    """Run Docker preprocessing container.

    Args:
        before_path: Path to the binary before the change.
        after_path: Path to the binary after the change.
        output_dir: Output directory for preprocessing results.
        docker_image: Docker image name for the preprocessor.
        skip_docker: Skip Docker preprocessing (use pre-computed outputs).
        force: Force re-run even if cached results exist.

    """
    if skip_docker:
        logger.info("Skipping Docker preprocessing (--skip-preprocessing)")
        return

    before_path = before_path.resolve()
    after_path = after_path.resolve()
    output_dir = output_dir.resolve()
    # The output directory is cleared of a previous pair's artifacts below, and
    # that clearing removes whole subtrees including ``vuln`` and ``patched``. An
    # input stored inside it is therefore deleted before the container that was
    # meant to read it starts — the binary under analysis, destroyed by the run
    # analysing it. Refusing is the only safe answer: the deletion cannot be
    # narrowed without leaving a previous pair's artifacts behind.
    for role, path in (("vulnerable", before_path), ("patched", after_path)):
        if path == output_dir or path.is_relative_to(output_dir):
            msg = (
                f"The {role} binary {path} is inside the output directory "
                f"{output_dir}, which preprocessing clears before it runs. "
                "Keep inputs outside the output directory."
            )
            raise ValueError(
                msg,
            )
    signature_database_root = SIGNATURE_DATABASE_ROOT.resolve()
    if not (signature_database_root / "catalog.json").is_file():
        msg = (
            f"Signature database catalog not found: "
            f"{signature_database_root / 'catalog.json'}"
        )
        raise FileNotFoundError(
            msg,
        )
    output_dir.mkdir(parents=True, exist_ok=True)
    cache_config = {
        "docker_image": docker_image,
        # The tag is mutable: rebuilding under the same name produces different
        # artifacts while the fingerprint stays put. Recording the image's own
        # ID means a rebuilt image is a cache miss, which is what stops a
        # fingerprint computed from new source being written over artifacts an
        # older image produced.
        "docker_image_id": _docker_image_id(docker_image),
        "docker_platform": PREPROCESSOR_PLATFORM,
        "signature_database": _signature_database_hash(signature_database_root),
    }

    # Check cache unless forced
    if not force and is_cached(
        output_dir,
        before_path,
        after_path,
        config=cache_config,
    ):
        artifacts = PreprocessingArtifacts(output_dir)
        try:
            if artifacts.is_complete():
                logger.info("Preprocessing skipped — cached results are up to date")
                return
        except RuntimeError as error:
            logger.warning("Cached preprocessing artifacts are ambiguous: %s", error)

    _remove_stale_artifacts(output_dir)

    # Determine input directory (both binaries should be in the same dir or we mount both)
    input_dir = before_path.parent

    container_name = f"vdentify-preprocess-{uuid.uuid4().hex}"
    cmd = [
        "docker",
        "run",
        "--rm",
        "--platform",
        PREPROCESSOR_PLATFORM,
        "--name",
        container_name,
        # The output directory identifies the work, so a caller that never
        # learns the generated container name can still find and stop it.
        "--label",
        f"{PREPROCESS_OUTPUT_LABEL}={output_dir}",
    ]
    memory_mb = os.getenv("VDENTIFY_PREPROCESS_MEMORY_MB")
    if memory_mb:
        cmd.extend(["--memory", f"{int(memory_mb)}m"])
    for variable in (
        "VDENTIFY_CODEQL_RAM_MB",
        "VDENTIFY_CODEQL_DISK_CACHE_MB",
    ):
        if value := os.getenv(variable):
            cmd.extend(["-e", f"{variable}={int(value)}"])
    if after_path.parent == input_dir:
        cmd.extend([
            "-v", f"{input_dir}:/data/input:ro",
            "-v", f"{output_dir}:/data/output",
        ])
        input_args = [
            "--before", f"/data/input/{before_path.name}",
            "--after", f"/data/input/{after_path.name}",
        ]
    else:
        cmd.extend([
            "-v", f"{before_path.parent}:/data/input_before:ro",
            "-v", f"{after_path.parent}:/data/input_after:ro",
            "-v", f"{output_dir}:/data/output",
        ])
        input_args = [
            "--before", f"/data/input_before/{before_path.name}",
            "--after", f"/data/input_after/{after_path.name}",
        ]
    cmd.extend([
        "-v",
        f"{signature_database_root}:{CONTAINER_SIGNATURE_DATABASE_ROOT}:ro",
    ])
    cmd.extend([docker_image, *input_args, "--output", "/data/output"])

    logger.info("Running preprocessing: %s", " ".join(cmd))
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except KeyboardInterrupt:
        subprocess.run(
            ["docker", "rm", "-f", container_name],
            capture_output=True,
            text=True,
            check=False,
        )
        raise
    if result.returncode != 0:
        logger.error(
            "Preprocessing failed (exit %d):\nstdout: %s\nstderr: %s",
            result.returncode,
            _output_excerpt(result.stdout or ""),
            _output_excerpt(result.stderr or ""),
        )
        failure_output = result.stderr or result.stdout or "no output"
        msg = (
            f"Preprocessing failed (exit {result.returncode}): "
            f"{_output_excerpt(failure_output, 1000)}"
        )
        raise RuntimeError(
            msg,
        )

    # Write cache manifest after successful run
    write_cache_manifest(
        output_dir,
        before_path,
        after_path,
        config=cache_config,
    )
    logger.info("Preprocessing complete")


def start_mcp_servers(
    docker_compose_file: Path | None = None,
    output_dir: Path | None = None,
    *,
    project_name: str | None = None,
    diff_port: int = 8891,
    binql_port: int = 8892,
) -> bool:
    """Start MCP servers via docker-compose.

    Args:
        docker_compose_file: Path to docker-compose.yml.
        output_dir: Host output directory mounted into the MCP containers.
        project_name: Optional isolated Compose project name.
        diff_port: Host port for the Diff MCP server.
        binql_port: Host port for the BinQL MCP server.

    Returns:
        True if servers started successfully.

    """
    compose_file = docker_compose_file or Path("docker-compose.yml")
    if not compose_file.exists():
        logger.warning("docker-compose.yml not found at %s", compose_file)
        return False

    logger.info("Starting MCP servers via docker-compose...")
    compose_env = os.environ.copy()
    compose_env["VDENTIFY_OUTPUT_DIR"] = str(
        (output_dir or Path("output")).expanduser().resolve(),
    )
    compose_env["VDENTIFY_MCP_DIFF_PORT"] = str(diff_port)
    compose_env["VDENTIFY_MCP_BINQL_PORT"] = str(binql_port)
    preprocess_memory_mb = int(
        os.getenv("VDENTIFY_PREPROCESS_MEMORY_MB", "16384"),
    )
    compose_env["VDENTIFY_MCP_MEMORY_MB"] = str(preprocess_memory_mb // 2)
    command = ["docker", "compose", "-f", str(compose_file)]
    if project_name:
        command.extend(["--project-name", project_name])
    command.extend([
        "up",
        "-d",
        "--wait",
        "diff-server",
        "binql-server",
    ])
    # Compose builds a missing service image automatically. Rebuilding on every
    # invocation made a normal analysis wait on a full CodeQL download, even when
    # the images were already present, and the quiet wget in the Dockerfile made
    # that look like a hung daemon. Opt in when source changes must be baked into
    # running services; normal startup should reuse the image that was explicitly
    # built by the Docker targets.
    if os.getenv("VDENTIFY_REBUILD_MCP", "").strip() == "1":
        command.insert(command.index("diff-server"), "--build")
    try:
        subprocess.run(
            command,
            check=True,
            capture_output=True,
            text=True,
            env=compose_env,
            timeout=MCP_START_TIMEOUT_SECONDS,
        )
    except subprocess.CalledProcessError as e:
        logger.exception("Failed to start MCP servers: %s", e.stderr)
        return False
    except subprocess.TimeoutExpired:
        logger.exception(
            "MCP image/container startup exceeded %ds; stop the compose project "
            "and inspect Docker/build logs",
            MCP_START_TIMEOUT_SECONDS,
        )
        stop_mcp_servers(docker_compose_file, project_name=project_name or compose_file.parent.name)
        return False

    # Compose reports a service with no healthcheck ready as soon as it is
    # running, which is before the server binds its port, so readiness is
    # established here instead.
    from vdentify.tools.mcp import wait_until_ready

    if not wait_until_ready((
        f"http://127.0.0.1:{diff_port}",
        f"http://127.0.0.1:{binql_port}",
    )):
        return False
    logger.info("All MCP servers are ready")
    return True


def stop_preprocess_containers(output_dir: Path) -> tuple[str, ...]:
    """Remove any preprocessing container still writing to ``output_dir``.

    ``docker run`` outlives the Python process that started it, and an
    interrupt only ever reaches the main thread — a worker blocked on the
    subprocess never sees it. Without this the container keeps extracting into
    the output directory long after the run was abandoned, so the next attempt
    races a writer it does not know about. Returns the containers removed.
    """
    listed = subprocess.run(
        [
            "docker",
            "ps",
            "--quiet",
            "--filter",
            f"label={PREPROCESS_OUTPUT_LABEL}={output_dir}",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    containers = tuple(listed.stdout.split())
    if not containers:
        return ()
    subprocess.run(
        ["docker", "rm", "--force", *containers],
        capture_output=True,
        text=True,
        check=False,
    )
    logger.warning(
        "Removed %d abandoned preprocessing container(s) for %s",
        len(containers),
        output_dir,
    )
    return containers


def stop_mcp_servers(
    docker_compose_file: Path | None = None,
    *,
    project_name: str,
) -> bool:
    """Stop one explicitly named Compose project."""
    compose_file = docker_compose_file or Path("docker-compose.yml")
    if not compose_file.exists():
        logger.warning("docker-compose.yml not found at %s", compose_file)
        return False
    result = subprocess.run(
        [
            "docker",
            "compose",
            "-f",
            str(compose_file),
            "--project-name",
            project_name,
            "down",
            "--remove-orphans",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        logger.error(
            "Failed to stop MCP Compose project %s: %s",
            project_name,
            result.stderr,
        )
        return False
    return True
