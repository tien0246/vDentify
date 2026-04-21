"""CVE Crawler MCP Server — optional CVE database lookup.

Provides tools to search and retrieve CVE information
for vulnerability classification enrichment.
"""

import json
import logging
import os

import httpx
from fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import PlainTextResponse

logger = logging.getLogger(__name__)

mcp = FastMCP("CVE Crawler MCP Server")

NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"


@mcp.tool()
def search_cve(keywords: str, results_per_page: int = 10) -> str:
    """Search CVE databases by keyword.

    Args:
        keywords: Search keywords (e.g., 'buffer overflow libpng').
        results_per_page: Maximum number of results to return.

    Returns:
        JSON string with matching CVE entries.
    """
    try:
        with httpx.Client(timeout=30.0) as client:
            response = client.get(
                NVD_API_BASE,
                params={
                    "keywordSearch": keywords,
                    "resultsPerPage": results_per_page,
                },
            )
            response.raise_for_status()
            data = response.json()

        results = []
        for vuln in data.get("vulnerabilities", []):
            cve = vuln.get("cve", {})
            descriptions = cve.get("descriptions", [])
            desc = next(
                (d["value"] for d in descriptions if d.get("lang") == "en"),
                "No description",
            )
            metrics = cve.get("metrics", {})
            cvss_v31 = metrics.get("cvssMetricV31", [{}])
            score = cvss_v31[0].get("cvssData", {}).get("baseScore") if cvss_v31 else None

            results.append({
                "cve_id": cve.get("id", ""),
                "description": desc,
                "cvss_score": score,
                "published": cve.get("published", ""),
            })

        return json.dumps({"status": "success", "results": results})
    except Exception as e:
        logger.error(f"search_cve failed: {e}")
        return json.dumps({"status": "failure", "error": str(e)})


@mcp.tool()
def get_cve_detail(cve_id: str) -> str:
    """Get full details for a specific CVE.

    Args:
        cve_id: CVE identifier (e.g., 'CVE-2024-1234').

    Returns:
        JSON string with detailed CVE information including CVSS, CWE, references.
    """
    try:
        with httpx.Client(timeout=30.0) as client:
            response = client.get(
                NVD_API_BASE,
                params={"cveId": cve_id},
            )
            response.raise_for_status()
            data = response.json()

        vulns = data.get("vulnerabilities", [])
        if not vulns:
            return json.dumps({"status": "failure", "error": f"CVE {cve_id} not found"})

        cve = vulns[0].get("cve", {})
        descriptions = cve.get("descriptions", [])
        desc = next(
            (d["value"] for d in descriptions if d.get("lang") == "en"),
            "No description",
        )

        # Extract CVSS
        metrics = cve.get("metrics", {})
        cvss_v31 = metrics.get("cvssMetricV31", [])
        cvss_data = cvss_v31[0].get("cvssData", {}) if cvss_v31 else {}

        # Extract CWEs
        weaknesses = cve.get("weaknesses", [])
        cwes = []
        for w in weaknesses:
            for d in w.get("description", []):
                if d.get("lang") == "en":
                    cwes.append(d["value"])

        # Extract references
        refs = [r.get("url", "") for r in cve.get("references", [])]

        detail = {
            "cve_id": cve.get("id", ""),
            "description": desc,
            "published": cve.get("published", ""),
            "last_modified": cve.get("lastModified", ""),
            "cvss_score": cvss_data.get("baseScore"),
            "cvss_severity": cvss_data.get("baseSeverity"),
            "cvss_vector": cvss_data.get("vectorString"),
            "cwes": cwes,
            "references": refs[:10],
        }

        return json.dumps({"status": "success", "detail": detail})
    except Exception as e:
        logger.error(f"get_cve_detail failed: {e}")
        return json.dumps({"status": "failure", "error": str(e)})


@mcp.custom_route("/health", methods=["GET"])
async def health_check(request: Request) -> PlainTextResponse:
    return PlainTextResponse("OK")


def main():
    port = int(os.getenv("PORT", "8893"))
    mcp.run(transport="http", host="0.0.0.0", port=port)


if __name__ == "__main__":
    main()
