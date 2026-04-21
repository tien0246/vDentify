"""CVE Intelligence MCP Server - multi-source CVE enrichment.

Queries multiple vulnerability intelligence sources inspired by SploitScan:
- cvelistV5 (GitHub) - primary CVE data
- NVD API - CVSS, CWE, references
- EPSS - exploitation probability scoring
- CISA KEV - known actively exploited vulnerabilities
- GitHub PoC Index - public proof-of-concept availability
- ExploitDB - published exploit code
- Nuclei Templates - detection template availability

Provides tools for the Vulnerability Analysis Agent to enrich
findings with real-world exploit intelligence.
"""

import csv
import json
import logging
import os
from io import StringIO

import httpx
from fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import PlainTextResponse

logger = logging.getLogger(__name__)

mcp = FastMCP("CVE Intelligence MCP Server")

# ── API endpoints ────────────────────────────────────────────────────
NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_GITHUB_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves"
EPSS_API_URL = "https://api.first.org/data/v1/epss"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
GITHUB_POC_URL = "https://poc-in-github.motikan2010.net/api/v1/"
EXPLOITDB_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv?ref_type=heads"
NUCLEI_URL = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"

GITHUB_SEARCH_API = "https://api.github.com/search/repositories"
GITHUB_README_MAX_CHARS = 2000

TIMEOUT = 30.0

# ── Shared HTTP client ───────────────────────────────────────────────

_client: httpx.Client | None = None


def _get_client() -> httpx.Client:
    global _client
    if _client is None or _client.is_closed:
        _client = httpx.Client(timeout=TIMEOUT, follow_redirects=True)
    return _client


def _safe_get(url: str, params: dict | None = None) -> dict | None:
    """GET request with error handling, returns parsed JSON or None."""
    try:
        resp = _get_client().get(url, params=params or {})
        resp.raise_for_status()
        return resp.json()
    except Exception as e:
        logger.warning("Request failed for %s: %s", url, e)
        return None


def _safe_get_text(url: str) -> str | None:
    """GET request returning raw text, or None on failure."""
    try:
        resp = _get_client().get(url)
        resp.raise_for_status()
        return resp.text
    except Exception as e:
        logger.warning("Request failed for %s: %s", url, e)
        return None


# ── cvelistV5 GitHub fetcher ─────────────────────────────────────────

def _build_cve_github_url(cve_id: str) -> str:
    """Build URL to fetch CVE JSON from cvelistV5 on GitHub."""
    parts = cve_id.split("-")
    if len(parts) != 3:
        raise ValueError(f"Invalid CVE ID format: {cve_id}")
    year = parts[1]
    seq = parts[2]
    thousand = seq[:-3] + "xxx"
    return f"{CVE_GITHUB_URL}/{year}/{thousand}/{cve_id}.json"


def _fetch_cve_from_github(cve_id: str) -> dict | None:
    """Fetch CVE data from cvelistV5 GitHub repository."""
    try:
        url = _build_cve_github_url(cve_id)
        return _safe_get(url)
    except ValueError:
        return None


def _extract_cve_github_details(data: dict) -> dict:
    """Extract key fields from cvelistV5 JSON format."""
    metadata = data.get("cveMetadata", {})
    cna = data.get("containers", {}).get("cna", {})

    descriptions = cna.get("descriptions", [])
    desc = next(
        (d["value"] for d in descriptions if d.get("lang") == "en"),
        next((d["value"] for d in descriptions), "No description"),
    )

    # Extract CVSS - try v3.1 first, then v4.0, then v3.0
    cvss_score = None
    cvss_severity = None
    cvss_vector = None
    for metric in cna.get("metrics", []):
        for key in ("cvssV3_1", "cvssV31", "cvssV4_0", "cvssV3_0"):
            if key in metric:
                cvss_data = metric[key]
                cvss_score = cvss_data.get("baseScore")
                cvss_severity = cvss_data.get("baseSeverity")
                cvss_vector = cvss_data.get("vectorString")
                break
        if cvss_score is not None:
            break

    # Extract CWEs from problemTypes
    cwes = []
    for pt in cna.get("problemTypes", []):
        for d in pt.get("descriptions", []):
            cwe_id = d.get("cweId", "")
            if cwe_id:
                cwes.append(cwe_id)

    # Affected products
    affected = []
    for a in cna.get("affected", []):
        vendor = a.get("vendor", "unknown")
        product = a.get("product", "unknown")
        affected.append(f"{vendor}/{product}")

    refs = [r.get("url", "") for r in cna.get("references", []) if r.get("url")]

    return {
        "cve_id": metadata.get("cveId", ""),
        "state": metadata.get("state", ""),
        "date_published": metadata.get("datePublished", ""),
        "date_updated": metadata.get("dateUpdated", ""),
        "description": desc,
        "cvss_score": cvss_score,
        "cvss_severity": cvss_severity,
        "cvss_vector": cvss_vector,
        "cwes": cwes,
        "affected_products": affected,
        "references": refs[:15],
    }


# ── NVD API fetcher ──────────────────────────────────────────────────

def _fetch_from_nvd(cve_id: str) -> dict | None:
    """Fetch CVE data from NVD API v2.0."""
    data = _safe_get(NVD_API_BASE, params={"cveId": cve_id})
    if not data:
        return None

    vulns = data.get("vulnerabilities", [])
    if not vulns:
        return None

    cve = vulns[0].get("cve", {})
    descriptions = cve.get("descriptions", [])
    desc = next(
        (d["value"] for d in descriptions if d.get("lang") == "en"),
        "No description",
    )

    metrics = cve.get("metrics", {})
    cvss_v31 = metrics.get("cvssMetricV31", [])
    cvss_data = cvss_v31[0].get("cvssData", {}) if cvss_v31 else {}

    weaknesses = cve.get("weaknesses", [])
    cwes = []
    for w in weaknesses:
        for d in w.get("description", []):
            if d.get("lang") == "en" and d.get("value", "").startswith("CWE-"):
                cwes.append(d["value"])

    refs = [r.get("url", "") for r in cve.get("references", [])]

    return {
        "cve_id": cve.get("id", ""),
        "description": desc,
        "published": cve.get("published", ""),
        "last_modified": cve.get("lastModified", ""),
        "cvss_score": cvss_data.get("baseScore"),
        "cvss_severity": cvss_data.get("baseSeverity"),
        "cvss_vector": cvss_data.get("vectorString"),
        "cwes": cwes,
        "references": refs[:15],
    }


# ── EPSS fetcher ─────────────────────────────────────────────────────

def _fetch_epss(cve_id: str) -> dict | None:
    """Fetch EPSS exploitation probability score."""
    data = _safe_get(EPSS_API_URL, params={"cve": cve_id})
    if not data:
        return None
    entries = data.get("data", [])
    if not entries:
        return None
    entry = entries[0]
    return {
        "epss_score": float(entry.get("epss", 0)),
        "epss_percentile": float(entry.get("percentile", 0)),
    }


# ── CISA KEV fetcher ─────────────────────────────────────────────────

# Cache the KEV feed per server lifetime
_cisa_cache: dict | None = None


def _fetch_cisa_kev(cve_id: str) -> dict | None:
    """Check if CVE is in CISA Known Exploited Vulnerabilities catalog."""
    global _cisa_cache
    if _cisa_cache is None:
        _cisa_cache = _safe_get(CISA_KEV_URL) or {}

    for vuln in _cisa_cache.get("vulnerabilities", []):
        if vuln.get("cveID") == cve_id:
            return {
                "in_kev": True,
                "vendor": vuln.get("vendorProject", ""),
                "product": vuln.get("product", ""),
                "vulnerability_name": vuln.get("vulnerabilityName", ""),
                "date_added": vuln.get("dateAdded", ""),
                "due_date": vuln.get("dueDate", ""),
                "ransomware_use": vuln.get("knownRansomwareCampaignUse", "Unknown"),
                "required_action": vuln.get("requiredAction", ""),
            }
    return {"in_kev": False}


# ── GitHub PoC fetcher ────────────────────────────────────────────────

def _fetch_github_pocs(cve_id: str) -> list[dict]:
    """Fetch public PoC repositories from GitHub PoC index and GitHub Search.

    Combines results from the motikan2010 PoC index and GitHub Search API,
    deduplicates by URL, and enriches each PoC with its README excerpt.
    """
    # Source 1: motikan2010 PoC index
    index_pocs = _fetch_pocs_from_index(cve_id)

    # Source 2: GitHub Search API
    search_pocs = _search_github_repos(cve_id)

    # Merge and deduplicate by URL
    seen_urls: set[str] = set()
    merged: list[dict] = []
    for poc in index_pocs + search_pocs:
        url = poc.get("url", "").rstrip("/").lower()
        if url and url not in seen_urls:
            seen_urls.add(url)
            merged.append(poc)

    # Enrich top PoCs with README content (limit to 3 to avoid rate limits)
    for poc in merged[:3]:
        readme = _fetch_poc_readme(poc["url"])
        if readme:
            poc["readme_excerpt"] = readme

    return merged[:10]


def _fetch_pocs_from_index(cve_id: str) -> list[dict]:
    """Fetch PoC repos from the motikan2010 GitHub PoC index."""
    data = _safe_get(GITHUB_POC_URL, params={"cve_id": cve_id})
    if not data:
        return []
    pocs = data.get("pocs", [])
    return [
        {
            "url": poc.get("html_url", ""),
            "description": poc.get("description", ""),
            "created_at": poc.get("created_at", ""),
            "stars": poc.get("stargazers_count", 0),
        }
        for poc in pocs[:10]
    ]


def _search_github_repos(cve_id: str) -> list[dict]:
    """Search GitHub repositories directly for CVE PoCs.

    Uses the GitHub Search API as a supplement to the PoC index,
    catching repos that may not yet be indexed.
    """
    headers = {"Accept": "application/vnd.github+json"}
    token = os.getenv("GITHUB_TOKEN") or os.getenv("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"

    try:
        resp = _get_client().get(
            GITHUB_SEARCH_API,
            params={"q": f"{cve_id} in:name,description,readme", "per_page": 5},
            headers=headers,
        )
        if resp.status_code != 200:
            logger.warning("GitHub Search API returned %s", resp.status_code)
            return []
        data = resp.json()
    except Exception as e:
        logger.warning("GitHub Search API request failed: %s", e)
        return []

    results = []
    for repo in data.get("items", [])[:5]:
        results.append({
            "url": repo.get("html_url", ""),
            "description": repo.get("description", "") or "",
            "created_at": repo.get("created_at", ""),
            "stars": repo.get("stargazers_count", 0),
        })
    return results


def _fetch_poc_readme(repo_url: str) -> str | None:
    """Fetch and truncate the README from a GitHub PoC repository.

    Extracts owner/repo from the URL and fetches README.md via
    raw.githubusercontent.com. Returns the first GITHUB_README_MAX_CHARS
    characters, or None on failure.
    """
    if not repo_url:
        return None
    try:
        # Extract owner/repo from https://github.com/owner/repo
        parts = repo_url.rstrip("/").split("/")
        if len(parts) < 2:
            return None
        owner, repo = parts[-2], parts[-1]
    except Exception:
        return None

    # Try common README filenames
    for filename in ("README.md", "readme.md", "README.rst", "README.txt", "README"):
        url = f"https://raw.githubusercontent.com/{owner}/{repo}/main/{filename}"
        text = _safe_get_text(url)
        if text:
            return text[:GITHUB_README_MAX_CHARS]

        # Try master branch as fallback
        url_master = f"https://raw.githubusercontent.com/{owner}/{repo}/master/{filename}"
        text = _safe_get_text(url_master)
        if text:
            return text[:GITHUB_README_MAX_CHARS]

    return None


# ── ExploitDB fetcher ────────────────────────────────────────────────

def _fetch_exploitdb(cve_id: str) -> list[dict]:
    """Search ExploitDB CSV index for exploits matching the CVE."""
    text = _safe_get_text(EXPLOITDB_URL)
    if not text:
        return []
    try:
        reader = csv.DictReader(StringIO(text))
        results = []
        for row in reader:
            codes = (row.get("codes") or "").split(";")
            if cve_id in (c.strip() for c in codes):
                eid = row.get("id", "")
                results.append({
                    "exploit_id": eid,
                    "description": row.get("description", ""),
                    "date": row.get("date_published", ""),
                    "type": row.get("type", ""),
                    "platform": row.get("platform", ""),
                    "url": f"https://www.exploit-db.com/exploits/{eid}" if eid else "",
                })
        return results[:10]
    except Exception as e:
        logger.warning("ExploitDB parse failed: %s", e)
        return []


# ── Priority calculation (SploitScan-inspired) ───────────────────────

CVSS_THRESHOLD = 6.0
EPSS_THRESHOLD = 0.2


def _calculate_priority(
    cvss_score: float | None,
    epss_score: float | None,
    in_kev: bool,
    has_public_exploits: bool,
) -> str:
    """Calculate patching priority rating (A+ to D)."""
    if in_kev or has_public_exploits:
        return "A+"
    cvss_ok = (cvss_score or 0) >= CVSS_THRESHOLD
    epss_ok = (epss_score or 0) >= EPSS_THRESHOLD
    if cvss_ok and epss_ok:
        return "A"
    if cvss_ok:
        return "B"
    if epss_ok:
        return "C"
    return "D"


# ══════════════════════════════════════════════════════════════════════
# MCP Tools
# ══════════════════════════════════════════════════════════════════════


@mcp.tool()
def get_cve_detail(cve_id: str) -> str:
    """Get comprehensive CVE details from multiple intelligence sources.

    Queries cvelistV5 (GitHub), NVD API, EPSS, CISA KEV, GitHub PoCs,
    and ExploitDB to build a complete vulnerability intelligence profile.

    Args:
        cve_id: CVE identifier (e.g., 'CVE-2024-1234').

    Returns:
        JSON with detailed CVE info: description, CVSS, CWEs, EPSS score,
        CISA KEV status, public exploits, and priority rating.
    """
    cve_id = cve_id.strip().upper()

    # Try cvelistV5 first (richer data), fall back to NVD
    github_data = _fetch_cve_from_github(cve_id)
    if github_data:
        detail = _extract_cve_github_details(github_data)
    else:
        nvd_data = _fetch_from_nvd(cve_id)
        if nvd_data:
            detail = nvd_data
        else:
            return json.dumps({
                "status": "failure",
                "error": f"CVE {cve_id} not found in cvelistV5 or NVD",
            })

    # Enrich with EPSS
    epss = _fetch_epss(cve_id)
    if epss:
        detail["epss_score"] = epss["epss_score"]
        detail["epss_percentile"] = epss["epss_percentile"]
    else:
        detail["epss_score"] = None
        detail["epss_percentile"] = None

    # Enrich with CISA KEV
    kev = _fetch_cisa_kev(cve_id)
    detail["cisa_kev"] = kev

    # Enrich with public exploits
    github_pocs = _fetch_github_pocs(cve_id)
    exploitdb = _fetch_exploitdb(cve_id)

    detail["github_pocs"] = github_pocs
    detail["exploitdb_exploits"] = exploitdb
    detail["has_public_exploits"] = len(github_pocs) > 0 or len(exploitdb) > 0
    detail["total_exploit_count"] = len(github_pocs) + len(exploitdb)

    # Build PoC intelligence summary from repo descriptions and READMEs
    poc_intel_parts: list[str] = []
    for poc in github_pocs:
        desc = poc.get("description", "")
        readme = poc.get("readme_excerpt", "")
        if desc:
            poc_intel_parts.append(f"[PoC repo: {poc.get('url', '')}]\n{desc}")
        if readme:
            poc_intel_parts.append(f"[README excerpt]\n{readme}")
    if poc_intel_parts:
        detail["poc_intelligence"] = "\n\n".join(poc_intel_parts)

    # Calculate priority
    detail["priority_rating"] = _calculate_priority(
        cvss_score=detail.get("cvss_score"),
        epss_score=detail.get("epss_score"),
        in_kev=kev.get("in_kev", False) if kev else False,
        has_public_exploits=detail["has_public_exploits"],
    )

    return json.dumps({"status": "success", "detail": detail})


@mcp.tool()
def search_cve(keywords: str, results_per_page: int = 10) -> str:
    """Search CVE databases by keyword via NVD API.

    Args:
        keywords: Search keywords (e.g., 'buffer overflow libpng').
        results_per_page: Maximum number of results to return.

    Returns:
        JSON with matching CVE entries including scores and descriptions.
    """
    try:
        data = _safe_get(NVD_API_BASE, params={
            "keywordSearch": keywords,
            "resultsPerPage": results_per_page,
        })
        if not data:
            return json.dumps({"status": "failure", "error": "NVD API request failed"})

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
                "description": desc[:300],
                "cvss_score": score,
                "published": cve.get("published", ""),
            })

        return json.dumps({"status": "success", "results": results})
    except Exception as e:
        logger.error("search_cve failed: %s", e)
        return json.dumps({"status": "failure", "error": str(e)})


@mcp.tool()
def get_epss_score(cve_id: str) -> str:
    """Get EPSS exploitation probability score for a CVE.

    EPSS (Exploit Prediction Scoring System) estimates the probability
    that a vulnerability will be exploited in the wild within 30 days.

    Args:
        cve_id: CVE identifier (e.g., 'CVE-2024-1234').

    Returns:
        JSON with EPSS score (0.0-1.0) and percentile ranking.
    """
    cve_id = cve_id.strip().upper()
    epss = _fetch_epss(cve_id)
    if epss:
        return json.dumps({"status": "success", **epss})
    return json.dumps({"status": "failure", "error": f"No EPSS data for {cve_id}"})


@mcp.tool()
def get_exploit_availability(cve_id: str) -> str:
    """Check public exploit availability across multiple sources.

    Queries GitHub PoC index, ExploitDB, and CISA KEV to determine
    if public exploits or active exploitation exist.

    Args:
        cve_id: CVE identifier (e.g., 'CVE-2024-1234').

    Returns:
        JSON with exploit data from GitHub PoCs, ExploitDB, and CISA KEV status.
    """
    cve_id = cve_id.strip().upper()

    github_pocs = _fetch_github_pocs(cve_id)
    exploitdb = _fetch_exploitdb(cve_id)
    kev = _fetch_cisa_kev(cve_id)

    result = {
        "cve_id": cve_id,
        "github_pocs": github_pocs,
        "exploitdb_exploits": exploitdb,
        "cisa_kev": kev,
        "has_public_exploits": len(github_pocs) > 0 or len(exploitdb) > 0,
        "actively_exploited": kev.get("in_kev", False) if kev else False,
        "total_exploit_count": len(github_pocs) + len(exploitdb),
    }

    return json.dumps({"status": "success", **result})


@mcp.tool()
def get_cve_priority(cve_id: str) -> str:
    """Calculate patching priority rating for a CVE.

    Uses CVSS score, EPSS exploitation probability, CISA KEV status,
    and public exploit availability to compute a priority rating:
    - A+: In CISA KEV or public exploits exist
    - A: CVSS >= 6.0 AND EPSS >= 0.2
    - B: CVSS >= 6.0
    - C: EPSS >= 0.2
    - D: Low priority

    Args:
        cve_id: CVE identifier (e.g., 'CVE-2024-1234').

    Returns:
        JSON with priority rating and contributing factors.
    """
    cve_id = cve_id.strip().upper()

    # Gather signals
    github_data = _fetch_cve_from_github(cve_id)
    cvss_score = None
    if github_data:
        details = _extract_cve_github_details(github_data)
        cvss_score = details.get("cvss_score")
    else:
        nvd = _fetch_from_nvd(cve_id)
        if nvd:
            cvss_score = nvd.get("cvss_score")

    epss = _fetch_epss(cve_id)
    epss_score = epss["epss_score"] if epss else None

    kev = _fetch_cisa_kev(cve_id)
    in_kev = kev.get("in_kev", False) if kev else False

    github_pocs = _fetch_github_pocs(cve_id)
    exploitdb = _fetch_exploitdb(cve_id)
    has_exploits = len(github_pocs) > 0 or len(exploitdb) > 0

    priority = _calculate_priority(cvss_score, epss_score, in_kev, has_exploits)

    return json.dumps({
        "status": "success",
        "cve_id": cve_id,
        "priority_rating": priority,
        "factors": {
            "cvss_score": cvss_score,
            "epss_score": epss_score,
            "in_cisa_kev": in_kev,
            "has_public_exploits": has_exploits,
            "github_poc_count": len(github_pocs),
            "exploitdb_count": len(exploitdb),
        },
    })


# ══════════════════════════════════════════════════════════════════════
# Web Search & Fetch (grounding context)
# ══════════════════════════════════════════════════════════════════════


DUCKDUCKGO_HTML_URL = "https://html.duckduckgo.com/html/"


def _ddg_search(query: str, max_results: int = 5) -> list[dict]:
    """Search DuckDuckGo HTML endpoint and parse results.

    Returns list of {title, url, snippet} dicts.
    """
    results: list[dict] = []
    try:
        resp = _get_client().post(
            DUCKDUCKGO_HTML_URL,
            data={"q": query},
            headers={
                "User-Agent": "Mozilla/5.0 (compatible; PatchPOC/1.0)",
                "Content-Type": "application/x-www-form-urlencoded",
            },
        )
        resp.raise_for_status()
        html = resp.text

        # Parse results from the HTML response.
        # DuckDuckGo HTML results are in <a class="result__a"> with
        # snippets in <a class="result__snippet">.
        import re

        # Extract result blocks
        blocks = re.findall(
            r'<a\s+rel="nofollow"\s+class="result__a"[^>]*href="([^"]*)"[^>]*>(.*?)</a>',
            html,
            re.DOTALL,
        )
        snippets = re.findall(
            r'<a\s+class="result__snippet"[^>]*>(.*?)</a>',
            html,
            re.DOTALL,
        )

        for idx, (url, title) in enumerate(blocks[:max_results]):
            # Clean HTML tags from title and snippet
            clean_title = re.sub(r"<[^>]+>", "", title).strip()
            clean_snippet = ""
            if idx < len(snippets):
                clean_snippet = re.sub(r"<[^>]+>", "", snippets[idx]).strip()

            # Decode DuckDuckGo redirect URLs
            if "uddg=" in url:
                match = re.search(r"uddg=([^&]+)", url)
                if match:
                    from urllib.parse import unquote
                    url = unquote(match.group(1))

            results.append({
                "title": clean_title,
                "url": url,
                "snippet": clean_snippet,
            })
    except Exception as e:
        logger.warning("DuckDuckGo search failed for '%s': %s", query, e)

    return results


def _fetch_page_text(url: str, max_chars: int = 4000) -> str:
    """Fetch a web page and extract readable text content."""
    try:
        resp = _get_client().get(
            url,
            headers={"User-Agent": "Mozilla/5.0 (compatible; PatchPOC/1.0)"},
            timeout=15.0,
        )
        resp.raise_for_status()
        html = resp.text

        import re
        # Remove script and style blocks
        text = re.sub(r"<script[^>]*>.*?</script>", "", html, flags=re.DOTALL)
        text = re.sub(r"<style[^>]*>.*?</style>", "", text, flags=re.DOTALL)
        # Remove HTML tags
        text = re.sub(r"<[^>]+>", " ", text)
        # Normalize whitespace
        text = re.sub(r"\s+", " ", text).strip()

        return text[:max_chars]
    except Exception as e:
        logger.warning("Page fetch failed for %s: %s", url, e)
        return ""


@mcp.tool()
def web_search(query: str, max_results: int = 5) -> str:
    """Search the web using DuckDuckGo for grounding context.

    Use this to research function names, application features, or
    vulnerability context that isn't available in the binary alone.

    Args:
        query: Search query string.
        max_results: Maximum number of results to return (1-10, default 5).

    Returns:
        JSON string with search results (title, url, snippet).
    """
    max_results = max(1, min(max_results, 10))
    logger.info("Tool call: web_search(query='%s', max_results=%d)", query, max_results)

    results = _ddg_search(query, max_results=max_results)
    logger.info("web_search: %d results for '%s'", len(results), query)

    return json.dumps({
        "status": "success",
        "query": query,
        "result_count": len(results),
        "results": results,
    })


@mcp.tool()
def web_fetch(url: str, max_chars: int = 4000) -> str:
    """Fetch and extract text content from a web page.

    Use this to read documentation, source code comments, or
    vulnerability advisories for grounding context.

    Args:
        url: URL to fetch.
        max_chars: Maximum characters to return (default 4000).

    Returns:
        JSON string with extracted page text.
    """
    max_chars = max(500, min(max_chars, 20000))
    logger.info("Tool call: web_fetch(url='%s', max_chars=%d)", url, max_chars)

    text = _fetch_page_text(url, max_chars=max_chars)
    logger.info("web_fetch: %d chars from %s", len(text), url)

    return json.dumps({
        "status": "success",
        "url": url,
        "content_length": len(text),
        "text": text,
    })


# ══════════════════════════════════════════════════════════════════════
# Server
# ══════════════════════════════════════════════════════════════════════


@mcp.custom_route("/health", methods=["GET"])
async def health_check(request: Request) -> PlainTextResponse:
    return PlainTextResponse("OK")


def main():
    port = int(os.getenv("PORT", "8893"))
    mcp.run(transport="http", host="0.0.0.0", port=port)


if __name__ == "__main__":
    main()
