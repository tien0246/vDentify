#!/usr/bin/env python3
"""Multi-model evaluation for PatchPOC vulnerability classification.

Tests multiple LLM models on their ability to:
1. Classify the correct CWE given a patch description and function context
2. Estimate CVSS base score
3. Identify the vulnerability type

Uses the 52-CVE benchmark dataset as ground truth.
Results are saved to benchmark/reports/model_eval_results.json
"""

import json
import re
import sys
import time
from pathlib import Path

import httpx
from dotenv import dotenv_values
from pydantic import BaseModel, Field

# Add src to path for CWE taxonomy
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "src"))
from patchpoc.cwe_taxonomy import canonical_cwe_id, cwe_match_score

# ── Configuration ───────────────────────────────────────────────────


class ModelEvalConfig(BaseModel):
    """Validated settings for the direct model-comparison benchmark."""

    base_url: str = Field(min_length=1)
    api_key: str = Field(min_length=1)
    models: list[str] = Field(min_length=1)
    max_retries: int = Field(ge=0)


def _load_config(env_path: Path) -> ModelEvalConfig:
    """Load benchmark credentials from the project ``.env`` file."""
    if not env_path.is_file():
        raise FileNotFoundError(f"Configuration file not found: {env_path}")

    config = dotenv_values(env_path)
    models_json = config.get("PATCHPOC_BENCHMARK_MODELS")
    if not models_json:
        raise ValueError("PATCHPOC_BENCHMARK_MODELS is required in .env")
    return ModelEvalConfig.model_validate(
        {
            "base_url": config.get("PATCHPOC_LLM_BASE_URL"),
            "api_key": config.get("PATCHPOC_LLM_API_KEY"),
            "models": json.loads(models_json),
            "max_retries": config.get("PATCHPOC_BENCHMARK_MAX_RETRIES"),
        }
    )

# ── Prompt template ─────────────────────────────────────────────────

SYSTEM_PROMPT = (
    "You are a binary vulnerability analysis expert. "
    "Given information about a security patch applied to a C project, "
    "classify the vulnerability that was fixed.\n\n"
    "You MUST respond in EXACTLY this JSON format:\n"
    '{"cwe": "CWE-NNN", "cvss": X.X, "type": "Vulnerability Type Name"}\n\n'
    "Rules:\n"
    "- Use the most specific CWE identifier (e.g., CWE-122 not CWE-119)\n"
    "- Classify the ROOT CAUSE, not the symptom\n"
    "- CVSS is the base score (0.0-10.0)\n"
    "- Respond with ONLY the JSON object, no explanation"
)


def build_user_prompt(entry: dict) -> str:
    """Build the evaluation prompt from a dataset entry."""
    return (
        f"Project: {entry['project']}\n"
        f"CVE: {entry['cve']}\n"
        f"Affected function: {entry['affected_function']}\n"
        f"Patch description: {entry['patch_description']}\n"
        f"Vulnerable version: {entry['vuln_version']}\n"
        f"Patched version: {entry['patched_version']}\n\n"
        "Classify this vulnerability. Respond with JSON only."
    )


# ── API call ────────────────────────────────────────────────────────


def call_model(
    model: str,
    entry: dict,
    client: httpx.Client,
    config: ModelEvalConfig,
) -> dict:
    """Call a model and parse the response."""
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": build_user_prompt(entry)},
    ]

    for attempt in range(config.max_retries + 1):
        try:
            t0 = time.time()
            resp = client.post(
                f"{config.base_url}/chat/completions",
                json={
                    "model": model,
                    "messages": messages,
                    "max_tokens": 200,
                    "temperature": 0.1,
                    "stream": False,
                },
            )
            latency = time.time() - t0

            if resp.status_code != 200:
                if attempt < config.max_retries:
                    time.sleep(2**attempt)
                    continue
                return {"error": f"HTTP {resp.status_code}: {resp.text[:200]}", "latency": latency}

            # Handle potential SSE data appended to response
            raw_text = resp.text

            # Check if response is SSE streaming format
            if raw_text.startswith("data: "):
                # Parse SSE chunks and assemble content
                content_parts = []
                for line in raw_text.split("\n"):
                    line = line.strip()
                    if line.startswith("data: ") and line != "data: [DONE]":
                        try:
                            chunk = json.loads(line[6:])
                            delta = chunk.get("choices", [{}])[0].get("delta", {})
                            if "content" in delta:
                                content_parts.append(delta["content"])
                        except json.JSONDecodeError:
                            pass
                content = "".join(content_parts).strip()
            else:
                try:
                    data = json.loads(raw_text)
                except json.JSONDecodeError:
                    # Strip SSE suffix (e.g., "data: [DONE]")
                    cleaned = raw_text.split("data:")[0].strip()
                    if cleaned.endswith("}"):
                        data = json.loads(cleaned)
                    else:
                        # Find the main JSON object by brace matching
                        brace_depth = 0
                        end_idx = 0
                        for ci, ch in enumerate(raw_text):
                            if ch == "{":
                                brace_depth += 1
                            elif ch == "}":
                                brace_depth -= 1
                                if brace_depth == 0:
                                    end_idx = ci + 1
                                    break
                        data = json.loads(raw_text[:end_idx])
                content = data["choices"][0]["message"]["content"].strip()

            # Parse JSON from response (handle markdown code blocks)
            content = re.sub(r"```json?\s*", "", content)
            content = re.sub(r"```\s*$", "", content)
            content = content.strip()

            # Find JSON object in response
            match = re.search(r"\{[^}]+\}", content)
            if not match:
                return {"error": f"No JSON found in: {content[:200]}", "latency": latency}

            parsed = json.loads(match.group())
            return {
                "cwe": str(parsed.get("cwe", "")).upper(),
                "cvss": float(parsed.get("cvss", 0)),
                "type": str(parsed.get("type", "")),
                "latency": latency,
                "raw": content,
            }

        except (httpx.TimeoutException, httpx.ConnectError) as e:
            if attempt < config.max_retries:
                time.sleep(2**attempt)
                continue
            return {"error": f"Connection error: {e}", "latency": 0}
        except (json.JSONDecodeError, KeyError, ValueError, UnboundLocalError) as e:
            raw_snippet = raw_text[:200] if "raw_text" in dir() else "(no response)"
            return {
                "error": f"Parse error: {e} - raw: {raw_snippet}",
                "latency": latency if "latency" in dir() else 0,
            }

    return {"error": "Max retries exceeded", "latency": 0}


# ── Scoring ─────────────────────────────────────────────────────────


def score_result(result: dict, gt: dict) -> dict:
    """Score a single result against ground truth."""
    if "error" in result:
        return {
            "vir": False,
            "cwe_exact": False,
            "cwe_hierarchy_score": 0.0,
            "cwe_hierarchy_match": False,
            "cvss_delta": abs(gt["gt_cvss"]),
            "error": result["error"],
        }

    detected_cwe = canonical_cwe_id(result["cwe"])
    gt_cwe = canonical_cwe_id(gt["gt_cwe"])

    hierarchy_score = cwe_match_score(detected_cwe, gt_cwe)

    return {
        "vir": bool(result.get("cwe")),
        "cwe_exact": detected_cwe == gt_cwe,
        "cwe_hierarchy_score": hierarchy_score,
        "cwe_hierarchy_match": hierarchy_score >= 0.6,
        "cvss_delta": abs(result.get("cvss", 0) - gt["gt_cvss"]),
        "detected_cwe": detected_cwe,
        "gt_cwe": gt_cwe,
        "detected_cvss": result.get("cvss", 0),
        "gt_cvss": gt["gt_cvss"],
    }


# ── Main evaluation loop ───────────────────────────────────────────


def evaluate_model(
    model: str,
    dataset: list,
    client: httpx.Client,
    config: ModelEvalConfig,
) -> dict:
    """Evaluate a single model on the full dataset."""
    results = []
    errors = 0
    total = len(dataset)

    for i, entry in enumerate(dataset):
        result = call_model(model, entry, client, config)
        scored = score_result(result, entry)
        scored["cve"] = entry["cve"]
        scored["project"] = entry["project"]
        scored["latency"] = result.get("latency", 0)
        results.append(scored)

        if "error" in scored:
            errors += 1

        # Progress
        status = (
            "OK"
            if scored.get("cwe_exact")
            else ("HIER" if scored.get("cwe_hierarchy_match") else "MISS")
        )
        if "error" in scored:
            status = "ERR"
        print(f"  [{i+1:2d}/{total}] {entry['cve']:20s} {status:4s}", end="")
        if "detected_cwe" in scored:
            print(f"  {scored['detected_cwe']:8s} vs {scored['gt_cwe']:8s}", end="")
        print(f"  ({scored['latency']:.1f}s)")

        # Rate limiting - small delay between requests
        time.sleep(0.5)

    # Aggregate metrics
    valid = [r for r in results if "error" not in r]
    n_valid = len(valid)

    if n_valid == 0:
        return {"model": model, "error": f"All {total} requests failed", "results": results}

    metrics = {
        "model": model,
        "total": total,
        "valid": n_valid,
        "errors": errors,
        "vir": sum(1 for r in valid if r["vir"]),
        "vir_pct": round(100 * sum(1 for r in valid if r["vir"]) / n_valid, 1),
        "vca_exact": sum(1 for r in valid if r["cwe_exact"]),
        "vca_exact_pct": round(100 * sum(1 for r in valid if r["cwe_exact"]) / n_valid, 1),
        "vca_hierarchy": sum(1 for r in valid if r["cwe_hierarchy_match"]),
        "vca_hierarchy_pct": round(
            100 * sum(1 for r in valid if r["cwe_hierarchy_match"]) / n_valid, 1
        ),
        "mean_cvss_delta": round(sum(r["cvss_delta"] for r in valid) / n_valid, 2),
        "mean_latency": round(sum(r["latency"] for r in valid) / n_valid, 2),
        "mean_hierarchy_score": round(sum(r["cwe_hierarchy_score"] for r in valid) / n_valid, 3),
    }

    return {**metrics, "results": results}


def print_summary(all_results: list):
    """Print a formatted comparison table."""
    print("\n" + "=" * 100)
    print("  Multi-Model Evaluation Summary")
    print("=" * 100)
    print(
        f"{'Model':<45s} {'N':>3s} {'VIR%':>6s} {'VCA-E%':>7s} {'VCA-H%':>7s} "
        f"{'ΔCVSS':>6s} {'Hier-μ':>7s} {'Lat(s)':>7s} {'Err':>4s}"
    )
    print("-" * 100)

    # Sort by VCA-hierarchy descending
    sorted_results = sorted(
        all_results,
        key=lambda r: r.get("vca_hierarchy_pct", 0),
        reverse=True,
    )

    for r in sorted_results:
        if "error" in r and "vca_hierarchy_pct" not in r:
            print(f"{r['model']:<45s}  ** ALL REQUESTS FAILED **")
            continue
        print(
            f"{r['model']:<45s} {r['valid']:>3d} "
            f"{r['vir_pct']:>5.1f}% {r['vca_exact_pct']:>6.1f}% {r['vca_hierarchy_pct']:>6.1f}% "
            f"{r['mean_cvss_delta']:>6.2f} {r['mean_hierarchy_score']:>6.3f} "
            f"{r['mean_latency']:>6.1f}s {r['errors']:>3d}"
        )

    print("=" * 100)
    print("\nVCA-E = Exact CWE match | VCA-H = Hierarchy-aware (score >= 0.6)")
    print("Hier-mu = Mean hierarchy score (1.0=exact, 0.8=parent/child, 0.6=grandparent)")


def _save_results(
    all_results: list,
    output_path: Path,
    dataset_size: int,
    base_url: str,
):
    """Save current results to disk (called after each model)."""
    compact = []
    for r in all_results:
        entry = {k: v for k, v in r.items() if k != "results"}
        entry["per_cve"] = [
            {k: v for k, v in res.items() if k != "raw"} for res in r.get("results", [])
        ]
        compact.append(entry)

    with open(output_path, "w") as f:
        json.dump(
            {
                "evaluation_date": time.strftime("%Y-%m-%d %H:%M:%S"),
                "base_url": base_url,
                "dataset_size": dataset_size,
                "models": compact,
            },
            f,
            indent=2,
        )


def main():
    repo_dir = Path(__file__).resolve().parents[2]
    config = _load_config(repo_dir / ".env")

    # Load dataset
    dataset_path = Path(__file__).resolve().parent.parent / "dataset.json"
    with open(dataset_path) as f:
        dataset = json.load(f)["dataset"]

    print(f"Loaded {len(dataset)} CVEs from {dataset_path.name}")
    print(f"LLM endpoint: {config.base_url}")
    print(f"Models to evaluate: {len(config.models)}")
    print()

    # Check which models are available
    client = httpx.Client(
        headers={"Authorization": f"Bearer {config.api_key}"},
        follow_redirects=True,
        timeout=None,
    )

    try:
        resp = client.get(f"{config.base_url}/models")
        available = {m["id"] for m in resp.json()["data"]}
    except Exception as e:
        print(f"Warning: Could not fetch model list: {e}")
        available = set(config.models)

    # Filter to available models
    models_to_eval = [model for model in config.models if model in available]
    skipped = [model for model in config.models if model not in available]
    if skipped:
        print(f"Skipping unavailable models: {skipped}")
    print(f"Evaluating {len(models_to_eval)} models\n")

    # Run evaluation
    all_results = []
    output_path = Path(__file__).resolve().parent.parent / "reports" / "model_eval_results.json"

    for i, model in enumerate(models_to_eval):
        print(f"\n{'='*60}")
        print(f"  Model {i+1}/{len(models_to_eval)}: {model}")
        print(f"{'='*60}")

        model_results = evaluate_model(model, dataset, client, config)
        all_results.append(model_results)

        # Print model summary
        if "vca_hierarchy_pct" in model_results:
            print(
                f"\n  Summary: VIR {model_results['vir_pct']}% | "
                f"VCA-exact {model_results['vca_exact_pct']}% | "
                f"VCA-hier {model_results['vca_hierarchy_pct']}% | "
                f"CVSS Δ {model_results['mean_cvss_delta']}"
            )

        # Save intermediate results after each model
        _save_results(all_results, output_path, len(dataset), config.base_url)

    # Print comparison
    print_summary(all_results)

    # Save results
    output_path = Path(__file__).resolve().parent.parent / "reports" / "model_eval_results.json"
    # Strip per-CVE results for compact output; keep summary
    compact = []
    for r in all_results:
        entry = {k: v for k, v in r.items() if k != "results"}
        # Keep per-CVE detail in separate key
        entry["per_cve"] = [
            {k: v for k, v in res.items() if k != "raw"} for res in r.get("results", [])
        ]
        compact.append(entry)

    with open(output_path, "w") as f:
        json.dump(
            {
                "evaluation_date": time.strftime("%Y-%m-%d %H:%M:%S"),
                "base_url": config.base_url,
                "dataset_size": len(dataset),
                "models": compact,
            },
            f,
            indent=2,
        )

    print(f"\nResults saved to {output_path}")
    client.close()


if __name__ == "__main__":
    main()
