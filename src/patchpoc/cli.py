#!/usr/bin/env python3
"""PatchPOC — Multi-agent binary patch analysis for vulnerability discovery.

Main entry point that orchestrates:
1. Docker preprocessing (IDA + BinExport + BinDiff + TRAP + CodeQL)
2. MCP server startup
3. CrewAI multi-agent analysis
"""

import argparse
import json
import logging
import subprocess
import sys
import time
from pathlib import Path

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("patchpoc")


def run_preprocessing(
    vuln_path: Path,
    patched_path: Path,
    output_dir: Path,
    docker_image: str = "patchpoc-preprocessor",
    skip_docker: bool = False,
) -> None:
    """Run Docker preprocessing container.

    Args:
        vuln_path: Path to the vulnerable binary.
        patched_path: Path to the patched binary.
        output_dir: Output directory for preprocessing results.
        docker_image: Docker image name for the preprocessor.
        skip_docker: Skip Docker preprocessing (use pre-computed outputs).
    """
    if skip_docker:
        logger.info("Skipping Docker preprocessing (--skip-preprocessing)")
        return

    vuln_path = vuln_path.resolve()
    patched_path = patched_path.resolve()
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    # Determine input directory (both binaries should be in the same dir or we mount both)
    input_dir = vuln_path.parent

    cmd = [
        "docker", "run", "--rm",
        "-v", f"{input_dir}:/data/input:ro",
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
            "-v", f"{vuln_path.parent}:/data/input_vuln:ro",
            "-v", f"{patched_path.parent}:/data/input_patched:ro",
            "-v", f"{output_dir}:/data/output",
            docker_image,
            "--vuln", f"/data/input_vuln/{vuln_path.name}",
            "--patched", f"/data/input_patched/{patched_path.name}",
            "--output", "/data/output",
        ]

    logger.info(f"Running preprocessing: {' '.join(cmd)}")
    result = subprocess.run(cmd, check=True)
    logger.info("Preprocessing complete")


def run_analysis(output_dir: Path, count: int = 10, cve_id: str | None = None) -> dict:
    """Run CrewAI multi-agent analysis.

    Args:
        output_dir: Directory containing preprocessing outputs.
        count: Number of candidate functions to analyze.
        cve_id: CVE identifier for vulnerability enrichment.

    Returns:
        Analysis result as a dictionary.
    """
    from patchpoc.config.llm_config import load_llm_config, get_config_value
    from patchpoc.agents.crew import create_crew

    load_llm_config()

    # Use config value for count if not explicitly overridden
    if count == 10:  # default was used
        count = get_config_value("candidate_function_count", count)

    crew = create_crew()

    inputs = {
        "diff_path": str(output_dir / "diff.BinDiff"),
        "vuln_db": str(output_dir / "vuln" / "codeql-db"),
        "patched_db": str(output_dir / "patched" / "codeql-db"),
        "vuln_export": str(output_dir / "vuln"),
        "patched_export": str(output_dir / "patched"),
        "count": count,
        "cve_id": cve_id or "",
    }

    # Find the actual BinExport files
    vuln_exports = list((output_dir / "vuln").glob("*.BinExport"))
    patched_exports = list((output_dir / "patched").glob("*.BinExport"))

    if vuln_exports:
        inputs["vuln_export"] = str(vuln_exports[0])
    if patched_exports:
        inputs["patched_export"] = str(patched_exports[0])

    logger.info(f"Starting CrewAI analysis with inputs: {json.dumps(inputs, indent=2)}")

    result = crew.kickoff(inputs=inputs)
    return result


def main():
    parser = argparse.ArgumentParser(
        description="PatchPOC — Multi-agent binary patch analysis",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Full pipeline with CVE enrichment
  patchpoc --vuln ./bins/vuln --patched ./bins/patched --cve CVE-2024-1234

  # Analyze without CVE (all patches analyzed)
  patchpoc --vuln ./bins/vuln --patched ./bins/patched

  # Skip preprocessing (use pre-computed outputs)
  patchpoc --vuln ./bins/vuln --patched ./bins/patched --cve CVE-2024-1234 --skip-preprocessing --output ./precomputed/

  # Analyze more functions
  patchpoc --vuln ./bins/vuln --patched ./bins/patched --cve CVE-2024-1234 --count 20
        """,
    )
    parser.add_argument(
        "--vuln", type=Path, required=True,
        help="Path to the vulnerable binary",
    )
    parser.add_argument(
        "--patched", type=Path, required=True,
        help="Path to the patched binary",
    )
    parser.add_argument(
        "--cve", type=str, default=None,
        help="CVE identifier for the vulnerability (e.g., CVE-2024-1234). "
             "If omitted, all patches are analyzed without CVE enrichment.",
    )
    parser.add_argument(
        "--output", type=Path, default=Path("./output"),
        help="Output directory (default: ./output)",
    )
    parser.add_argument(
        "--count", type=int, default=10,
        help="Number of candidate functions to analyze (default: 10)",
    )
    parser.add_argument(
        "--skip-preprocessing", action="store_true",
        help="Skip Docker preprocessing (use pre-computed outputs)",
    )
    parser.add_argument(
        "--docker-image", type=str, default="patchpoc-preprocessor",
        help="Docker image name for preprocessing (default: patchpoc-preprocessor)",
    )
    parser.add_argument(
        "--output-json", type=Path, default=None,
        help="Path to write the final report as JSON",
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true",
        help="Enable verbose logging",
    )
    args = parser.parse_args()

    # Apply log_level from config if available
    from patchpoc.config.llm_config import load_llm_config, get_config_value
    load_llm_config()
    config_log_level = get_config_value("log_level", "INFO")
    logging.getLogger().setLevel(getattr(logging, config_log_level.upper(), logging.INFO))

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    if args.cve:
        logger.info(f"Analyzing CVE: {args.cve}")
    else:
        logger.info("No CVE specified — analyzing all patches without CVE enrichment")

    total_start = time.time()

    # Phase 1: Docker preprocessing
    logger.info("=" * 60)
    logger.info("[Phase 1] Docker Preprocessing")
    logger.info("=" * 60)
    phase1_start = time.time()

    try:
        run_preprocessing(
            args.vuln, args.patched, args.output,
            docker_image=args.docker_image,
            skip_docker=args.skip_preprocessing,
        )
    except subprocess.CalledProcessError as e:
        logger.error(f"Preprocessing failed: {e}")
        sys.exit(1)

    phase1_elapsed = time.time() - phase1_start
    logger.info(f"[Phase 1] Complete ({phase1_elapsed:.2f}s)")

    # Phase 2: Multi-agent analysis
    logger.info("=" * 60)
    logger.info("[Phase 2] Multi-Agent Analysis")
    logger.info("=" * 60)
    phase2_start = time.time()

    try:
        result = run_analysis(args.output, count=args.count, cve_id=args.cve)
    except Exception as e:
        logger.error(f"Analysis failed: {e}")
        sys.exit(1)

    phase2_elapsed = time.time() - phase2_start
    logger.info(f"[Phase 2] Complete ({phase2_elapsed:.2f}s)")

    # Output
    total_elapsed = time.time() - total_start
    logger.info("=" * 60)
    logger.info(f"Analysis complete in {total_elapsed:.2f}s")
    logger.info("=" * 60)

    print(result)

    if args.output_json:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        with open(args.output_json, "w") as f:
            if hasattr(result, "model_dump"):
                json.dump(result.model_dump(), f, indent=2)
            elif hasattr(result, "json_dict"):
                json.dump(result.json_dict, f, indent=2)
            else:
                json.dump({"result": str(result)}, f, indent=2)
        logger.info(f"Report saved to {args.output_json}")


if __name__ == "__main__":
    main()
