"""Docker-based preprocessing orchestration.

Extracted from ``patchpoc.cli`` — runs the Docker preprocessing container
and starts MCP servers via docker-compose.
"""

import logging
import subprocess
import time
from pathlib import Path

from patchpoc.preprocessing.artifacts import PreprocessingArtifacts
from patchpoc.preprocessing.cache import is_cached, write_cache_manifest

logger = logging.getLogger("patchpoc")


def run_preprocessing(
    vuln_path: Path,
    patched_path: Path,
    output_dir: Path,
    docker_image: str = "patchpoc-preprocessor",
    skip_docker: bool = False,
    force: bool = False,
) -> None:
    """Run Docker preprocessing container.

    Args:
        vuln_path: Path to the vulnerable binary.
        patched_path: Path to the patched binary.
        output_dir: Output directory for preprocessing results.
        docker_image: Docker image name for the preprocessor.
        skip_docker: Skip Docker preprocessing (use pre-computed outputs).
        force: Force re-run even if cached results exist.
    """
    if skip_docker:
        logger.info("Skipping Docker preprocessing (--skip-preprocessing)")
        return

    vuln_path = vuln_path.resolve()
    patched_path = patched_path.resolve()
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    # Check cache unless forced
    if not force and is_cached(output_dir, vuln_path, patched_path):
        artifacts = PreprocessingArtifacts(output_dir)
        if artifacts.is_complete():
            logger.info("Preprocessing skipped — cached results are up to date")
            return

    # Determine input directory (both binaries should be in the same dir or we mount both)
    input_dir = vuln_path.parent

    cmd = [
        "docker", "run", "--rm",
        "-v", f"{input_dir}:/data/input",
        "-v", f"{output_dir}:/data/output",
        docker_image,
        "--vuln", f"/data/input/{vuln_path.name}",
        "--patched", f"/data/input/{patched_path.name}",
        "--output", "/data/output",
    ]

    # If binaries are in different directories, mount both
    if patched_path.parent != input_dir:
        cmd = [
            "docker", "run", "--rm",
            "-v", f"{vuln_path.parent}:/data/input_vuln",
            "-v", f"{patched_path.parent}:/data/input_patched",
            "-v", f"{output_dir}:/data/output",
            docker_image,
            "--vuln", f"/data/input_vuln/{vuln_path.name}",
            "--patched", f"/data/input_patched/{patched_path.name}",
            "--output", "/data/output",
        ]

    logger.info("Running preprocessing: %s", " ".join(cmd))
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        logger.error(
            "Preprocessing failed (exit %d):\nstdout: %s\nstderr: %s",
            result.returncode,
            (result.stdout or "")[:2000],
            (result.stderr or "")[:2000],
        )
        raise RuntimeError(
            f"Preprocessing failed (exit {result.returncode}): "
            f"{(result.stderr or result.stdout or 'no output')[:500]}"
        )

    # Write cache manifest after successful run
    write_cache_manifest(output_dir, vuln_path, patched_path)
    logger.info("Preprocessing complete")


def start_mcp_servers(docker_compose_file: Path | None = None) -> bool:
    """Start MCP servers via docker-compose.

    Args:
        docker_compose_file: Path to docker-compose.yml.

    Returns:
        True if servers started successfully.
    """
    compose_file = docker_compose_file or Path("docker-compose.yml")
    if not compose_file.exists():
        logger.warning("docker-compose.yml not found at %s", compose_file)
        return False

    logger.info("Starting MCP servers via docker-compose...")
    try:
        subprocess.run(
            ["docker", "compose", "-f", str(compose_file), "up", "-d",
             "diff-server", "binql-server"],
            check=True, capture_output=True, text=True,
        )
        # Wait for servers to become healthy
        import httpx
        for _ in range(15):
            time.sleep(2)
            try:
                if all(
                    httpx.get(f"http://localhost:{port}/health", timeout=2).status_code == 200
                    for port in (8891, 8892)
                ):
                    logger.info("All MCP servers are healthy")
                    return True
            except (httpx.HTTPError, httpx.TimeoutException, OSError):
                continue
        logger.warning("MCP servers started but health checks timed out")
        return True
    except subprocess.CalledProcessError as e:
        logger.error("Failed to start MCP servers: %s", e.stderr)
        return False
