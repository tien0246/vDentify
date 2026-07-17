"""CVE intelligence client — multi-source vulnerability enrichment.

Queries multiple vulnerability intelligence sources (inspired by SploitScan):
- cvelistV5 (GitHub) — primary CVE data
- NVD API — CVSS, CWE, references
- EPSS — exploitation probability scoring
- CISA KEV — known actively exploited vulnerabilities
- GitHub PoC Index — public proof-of-concept availability
- ExploitDB — published exploit code

All functions are plain Python (no MCP), called deterministically
by the analysis pipeline before the agent crew runs.
"""

from __future__ import annotations

import csv
import logging
from io import StringIO
from typing import cast
from urllib.parse import urlsplit

import httpx

logger = logging.getLogger(__name__)

# ── API endpoints ────────────────────────────────────────────────────
NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_GITHUB_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves"
EPSS_API_URL = "https://api.first.org/data/v1/epss"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
GITHUB_POC_URL = "https://poc-in-github.motikan2010.net/api/v1/"
EXPLOITDB_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv?ref_type=heads"

GITHUB_SEARCH_API = "https://api.github.com/search/repositories"
GITHUB_README_MAX_CHARS = 2000
GITHUB_ARTIFACT_MAX_FILES = 4
GITHUB_ARTIFACT_MAX_FILE_BYTES = 40_000
GITHUB_ARTIFACT_MAX_CHARS = 8000
GITHUB_ARTIFACT_SCAN_LIMIT = 20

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
        return cast(dict, resp.json())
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

    cwes = []
    for pt in cna.get("problemTypes", []):
        for d in pt.get("descriptions", []):
            cwe_id = d.get("cweId", "")
            if cwe_id:
                cwes.append(cwe_id)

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

def _fetch_github_pocs(
    cve_id: str,
    github_token: str | None = None,
) -> list[dict]:
    """Fetch public PoC repositories from GitHub PoC index and GitHub Search."""
    index_pocs = _fetch_pocs_from_index(cve_id)
    search_pocs = _search_github_repos(cve_id, github_token)

    seen_urls: set[str] = set()
    merged: list[dict] = []
    for poc in index_pocs + search_pocs:
        url = poc.get("url", "").rstrip("/").lower()
        if url and url not in seen_urls:
            seen_urls.add(url)
            merged.append(poc)

    for poc in merged[:3]:
        readme = _fetch_poc_readme(poc["url"])
        if readme:
            poc["readme_excerpt"] = readme
        artifacts = _fetch_poc_artifacts(poc["url"], github_token)
        if artifacts:
            poc["artifact_excerpts"] = artifacts

    return merged[:10]


def _github_headers(github_token: str | None = None) -> dict[str, str]:
    headers = {"Accept": "application/vnd.github+json"}
    if github_token:
        headers["Authorization"] = f"Bearer {github_token}"
    return headers


def _fetch_poc_artifacts(
    repo_url: str,
    github_token: str | None = None,
) -> list[dict[str, str]]:
    """Fetch small source files from a GitHub PoC repository."""
    parsed = urlsplit(repo_url)
    path_parts = [part for part in parsed.path.split("/") if part]
    if parsed.hostname != "github.com" or len(path_parts) != 2:
        return []

    owner, repo = path_parts
    api_base = f"https://api.github.com/repos/{owner}/{repo}"
    try:
        client = _get_client()
        metadata_response = client.get(api_base, headers=_github_headers(github_token))
        metadata_response.raise_for_status()
        default_branch = metadata_response.json()["default_branch"]

        tree_response = client.get(
            f"{api_base}/git/trees/{default_branch}",
            params={"recursive": "1"},
            headers=_github_headers(github_token),
        )
        tree_response.raise_for_status()
        tree = tree_response.json()["tree"]
    except Exception as e:
        logger.warning("GitHub PoC artifact listing failed for %s: %s", repo_url, e)
        return []

    candidates = [
        item for item in tree
        if item["type"] == "blob"
        and item["size"] <= GITHUB_ARTIFACT_MAX_FILE_BYTES
    ]
    candidates.sort(key=lambda item: (item["path"].count("/"), item["path"]))

    excerpts: list[dict[str, str]] = []
    remaining_chars = GITHUB_ARTIFACT_MAX_CHARS
    for item in candidates[:GITHUB_ARTIFACT_SCAN_LIMIT]:
        raw_url = (
            f"https://raw.githubusercontent.com/{owner}/{repo}/"
            f"{default_branch}/{item['path']}"
        )
        try:
            response = _get_client().get(raw_url)
            response.raise_for_status()
            content = response.content
            if b"\x00" in content:
                continue
            source = content.decode("utf-8")
        except (httpx.HTTPError, UnicodeDecodeError) as e:
            logger.debug("Skipping non-text PoC artifact %s: %s", item["path"], e)
            continue
        excerpt = source[:remaining_chars]
        excerpts.append({"path": item["path"], "content": excerpt})
        remaining_chars -= len(excerpt)
        if remaining_chars == 0 or len(excerpts) == GITHUB_ARTIFACT_MAX_FILES:
            break
    return excerpts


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


def _search_github_repos(
    cve_id: str,
    github_token: str | None = None,
) -> list[dict]:
    """Search GitHub repositories directly for CVE PoCs."""
    try:
        resp = _get_client().get(
            GITHUB_SEARCH_API,
            params={"q": f"{cve_id} in:name,description,readme", "per_page": 5},
            headers=_github_headers(github_token),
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
    """Fetch and truncate the README from a GitHub PoC repository."""
    if not repo_url:
        return None
    try:
        parts = repo_url.rstrip("/").split("/")
        if len(parts) < 2:
            return None
        owner, repo = parts[-2], parts[-1]
    except Exception:
        return None

    for filename in ("README.md", "readme.md", "README.rst", "README.txt", "README"):
        url = f"https://raw.githubusercontent.com/{owner}/{repo}/main/{filename}"
        text = _safe_get_text(url)
        if text:
            return text[:GITHUB_README_MAX_CHARS]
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


# ── Priority calculation ─────────────────────────────────────────────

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
# Public API
# ══════════════════════════════════════════════════════════════════════


def get_cve_detail(cve_id: str, github_token: str | None = None) -> dict:
    """Get comprehensive CVE details from multiple intelligence sources.

    Returns a dict with status="success" and a "detail" sub-dict, or
    status="failure" on error.
    """
    cve_id = cve_id.strip().upper()

    github_data = _fetch_cve_from_github(cve_id)
    if github_data:
        detail = _extract_cve_github_details(github_data)
    else:
        nvd_data = _fetch_from_nvd(cve_id)
        if nvd_data:
            detail = nvd_data
        else:
            return {"status": "failure", "error": f"CVE {cve_id} not found in cvelistV5 or NVD"}

    epss = _fetch_epss(cve_id)
    if epss:
        detail["epss_score"] = epss["epss_score"]
        detail["epss_percentile"] = epss["epss_percentile"]
    else:
        detail["epss_score"] = None
        detail["epss_percentile"] = None

    kev = _fetch_cisa_kev(cve_id)
    detail["cisa_kev"] = kev

    github_pocs = _fetch_github_pocs(cve_id, github_token)
    exploitdb = _fetch_exploitdb(cve_id)

    detail["github_pocs"] = github_pocs
    detail["exploitdb_exploits"] = exploitdb
    detail["has_public_exploits"] = len(github_pocs) > 0 or len(exploitdb) > 0
    detail["total_exploit_count"] = len(github_pocs) + len(exploitdb)

    poc_intel_parts: list[str] = []
    for poc in github_pocs:
        desc = poc.get("description", "")
        readme = poc.get("readme_excerpt", "")
        artifacts = poc.get("artifact_excerpts", [])
        if desc:
            poc_intel_parts.append(f"[PoC repo: {poc.get('url', '')}]\n{desc}")
        if readme:
            poc_intel_parts.append(f"[README excerpt]\n{readme}")
        for artifact in artifacts:
            poc_intel_parts.append(
                f"[PoC source: {artifact['path']}]\n{artifact['content']}"
            )
    if poc_intel_parts:
        detail["poc_intelligence"] = "\n\n".join(poc_intel_parts)

    detail["priority_rating"] = _calculate_priority(
        cvss_score=detail.get("cvss_score"),
        epss_score=detail.get("epss_score"),
        in_kev=kev.get("in_kev", False) if kev else False,
        has_public_exploits=detail["has_public_exploits"],
    )

    return {"status": "success", "detail": detail}


def search_cve(keywords: str, results_per_page: int = 10) -> dict:
    """Search CVE databases by keyword via NVD API."""
    try:
        data = _safe_get(NVD_API_BASE, params={
            "keywordSearch": keywords,
            "resultsPerPage": results_per_page,
        })
        if not data:
            return {"status": "failure", "error": "NVD API request failed"}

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

        return {"status": "success", "results": results}
    except Exception as e:
        logger.error("search_cve failed: %s", e)
        return {"status": "failure", "error": str(e)}


def get_epss_score(cve_id: str) -> dict:
    """Get EPSS exploitation probability score for a CVE."""
    cve_id = cve_id.strip().upper()
    epss = _fetch_epss(cve_id)
    if epss:
        return {"status": "success", **epss}
    return {"status": "failure", "error": f"No EPSS data for {cve_id}"}


def get_exploit_availability(cve_id: str) -> dict:
    """Check public exploit availability across multiple sources."""
    cve_id = cve_id.strip().upper()
    github_pocs = _fetch_github_pocs(cve_id)
    exploitdb = _fetch_exploitdb(cve_id)
    kev = _fetch_cisa_kev(cve_id)

    return {
        "status": "success",
        "cve_id": cve_id,
        "github_pocs": github_pocs,
        "exploitdb_exploits": exploitdb,
        "cisa_kev": kev,
        "has_public_exploits": len(github_pocs) > 0 or len(exploitdb) > 0,
        "actively_exploited": kev.get("in_kev", False) if kev else False,
        "total_exploit_count": len(github_pocs) + len(exploitdb),
    }


def get_cve_priority(cve_id: str) -> dict:
    """Calculate patching priority rating for a CVE."""
    cve_id = cve_id.strip().upper()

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

    return {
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
    }
