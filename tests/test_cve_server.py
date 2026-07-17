"""Tests for patchpoc.tools.cve — CVE intelligence functions (pure logic + mocked HTTP).

The CVE integration is a local tool; no separate CVE MCP service is required.
After migration, CVE functions are plain Python in patchpoc.tools.cve and
web functions are in patchpoc.tools.web_search.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from patchpoc.tools.cve import (
    _build_cve_github_url,
    _calculate_priority,
    _extract_cve_github_details,
    _fetch_epss,
    _fetch_cisa_kev,
    _fetch_exploitdb,
    _fetch_from_nvd,
    _fetch_github_pocs,
    _fetch_pocs_from_index,
    _fetch_poc_readme,
    _search_github_repos,
    get_cve_detail,
    get_epss_score,
    get_exploit_availability,
    get_cve_priority,
    search_cve,
)


# ══════════════════════════════════════════════════════════════════════
# Pure logic tests — no mocking needed
# ══════════════════════════════════════════════════════════════════════


class TestBuildCveGithubUrl:
    """Tests for _build_cve_github_url()."""

    def test_standard_cve(self):
        url = _build_cve_github_url("CVE-2024-1234")
        assert url.endswith("/2024/1xxx/CVE-2024-1234.json")
        assert "cvelistV5" in url

    def test_five_digit_seq(self):
        url = _build_cve_github_url("CVE-2023-45678")
        assert "/2023/45xxx/" in url

    def test_six_digit_seq(self):
        url = _build_cve_github_url("CVE-2021-123456")
        assert "/2021/123xxx/" in url

    def test_invalid_format_raises(self):
        with pytest.raises(ValueError, match="Invalid CVE ID format"):
            _build_cve_github_url("INVALID-FORMAT")

    def test_too_few_parts(self):
        with pytest.raises(ValueError, match="Invalid CVE ID format"):
            _build_cve_github_url("CVE-2024")


class TestCalculatePriority:
    """Tests for _calculate_priority()."""

    def test_kev_is_aplus(self):
        assert _calculate_priority(5.0, 0.1, True, False) == "A+"

    def test_public_exploits_is_aplus(self):
        assert _calculate_priority(5.0, 0.1, False, True) == "A+"

    def test_kev_and_exploits_is_aplus(self):
        assert _calculate_priority(9.8, 0.9, True, True) == "A+"

    def test_high_cvss_and_epss_is_a(self):
        assert _calculate_priority(7.5, 0.3, False, False) == "A"

    def test_high_cvss_only_is_b(self):
        assert _calculate_priority(8.0, 0.1, False, False) == "B"

    def test_high_epss_only_is_c(self):
        assert _calculate_priority(3.0, 0.5, False, False) == "C"

    def test_low_everything_is_d(self):
        assert _calculate_priority(2.0, 0.05, False, False) == "D"

    def test_none_scores_is_d(self):
        assert _calculate_priority(None, None, False, False) == "D"

    def test_threshold_boundary_cvss(self):
        assert _calculate_priority(6.0, 0.0, False, False) == "B"
        assert _calculate_priority(5.9, 0.0, False, False) == "D"

    def test_threshold_boundary_epss(self):
        assert _calculate_priority(0.0, 0.2, False, False) == "C"
        assert _calculate_priority(0.0, 0.19, False, False) == "D"


class TestExtractCveGithubDetails:
    """Tests for _extract_cve_github_details()."""

    SAMPLE_CVE_DATA = {
        "cveMetadata": {
            "cveId": "CVE-2024-1234",
            "state": "PUBLISHED",
            "datePublished": "2024-01-15T00:00:00.000Z",
            "dateUpdated": "2024-01-20T00:00:00.000Z",
        },
        "containers": {
            "cna": {
                "descriptions": [
                    {"lang": "en", "value": "A buffer overflow in libfoo"},
                ],
                "metrics": [
                    {
                        "cvssV3_1": {
                            "baseScore": 9.8,
                            "baseSeverity": "CRITICAL",
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        }
                    }
                ],
                "problemTypes": [
                    {
                        "descriptions": [
                            {"cweId": "CWE-121", "lang": "en", "description": "Stack-based Buffer Overflow"}
                        ]
                    }
                ],
                "affected": [
                    {"vendor": "libfoo", "product": "libfoo"},
                ],
                "references": [
                    {"url": "https://example.com/advisory/1234"},
                    {"url": "https://github.com/libfoo/libfoo/commit/abc123"},
                ],
            }
        },
    }

    def test_extracts_basic_fields(self):
        details = _extract_cve_github_details(self.SAMPLE_CVE_DATA)
        assert details["cve_id"] == "CVE-2024-1234"
        assert details["state"] == "PUBLISHED"
        assert "buffer overflow" in details["description"]

    def test_extracts_cvss(self):
        details = _extract_cve_github_details(self.SAMPLE_CVE_DATA)
        assert details["cvss_score"] == 9.8
        assert details["cvss_severity"] == "CRITICAL"
        assert "CVSS:3.1" in details["cvss_vector"]

    def test_extracts_cwes(self):
        details = _extract_cve_github_details(self.SAMPLE_CVE_DATA)
        assert "CWE-121" in details["cwes"]

    def test_extracts_affected_products(self):
        details = _extract_cve_github_details(self.SAMPLE_CVE_DATA)
        assert "libfoo/libfoo" in details["affected_products"]

    def test_extracts_references(self):
        details = _extract_cve_github_details(self.SAMPLE_CVE_DATA)
        assert len(details["references"]) == 2

    def test_missing_cvss(self):
        data = {
            "cveMetadata": {"cveId": "CVE-2024-0001"},
            "containers": {
                "cna": {
                    "descriptions": [{"lang": "en", "value": "Test"}],
                    "metrics": [],
                    "problemTypes": [],
                    "affected": [],
                    "references": [],
                }
            },
        }
        details = _extract_cve_github_details(data)
        assert details["cvss_score"] is None
        assert details["cvss_severity"] is None
        assert details["cwes"] == []

    def test_non_english_description_fallback(self):
        data = {
            "cveMetadata": {"cveId": "CVE-2024-0002"},
            "containers": {
                "cna": {
                    "descriptions": [
                        {"lang": "fr", "value": "Une vulnérabilité"},
                    ],
                    "metrics": [],
                    "problemTypes": [],
                    "affected": [],
                    "references": [],
                }
            },
        }
        details = _extract_cve_github_details(data)
        assert "vulnérabilité" in details["description"]


# ══════════════════════════════════════════════════════════════════════
# Mocked HTTP tests — test internal fetchers with fake API responses
# ══════════════════════════════════════════════════════════════════════


class TestFetchEpss:
    """Tests for _fetch_epss()."""

    @patch("patchpoc.tools.cve._safe_get")
    def test_returns_score_and_percentile(self, mock_get):
        mock_get.return_value = {
            "data": [{"epss": "0.95", "percentile": "0.99"}]
        }
        result = _fetch_epss("CVE-2024-1234")
        assert result["epss_score"] == 0.95
        assert result["epss_percentile"] == 0.99

    @patch("patchpoc.tools.cve._safe_get")
    def test_returns_none_on_failure(self, mock_get):
        mock_get.return_value = None
        assert _fetch_epss("CVE-2024-9999") is None

    @patch("patchpoc.tools.cve._safe_get")
    def test_returns_none_on_empty_data(self, mock_get):
        mock_get.return_value = {"data": []}
        assert _fetch_epss("CVE-2024-0000") is None


class TestFetchCisaKev:
    """Tests for _fetch_cisa_kev()."""

    @patch("patchpoc.tools.cve._cisa_cache", None)
    @patch("patchpoc.tools.cve._safe_get")
    def test_found_in_kev(self, mock_get):
        mock_get.return_value = {
            "vulnerabilities": [
                {
                    "cveID": "CVE-2024-1234",
                    "vendorProject": "Acme",
                    "product": "Widget",
                    "vulnerabilityName": "Acme Widget RCE",
                    "dateAdded": "2024-01-15",
                    "dueDate": "2024-02-15",
                    "knownRansomwareCampaignUse": "Known",
                    "requiredAction": "Apply update",
                }
            ]
        }
        result = _fetch_cisa_kev("CVE-2024-1234")
        assert result["in_kev"] is True
        assert result["vendor"] == "Acme"
        assert result["ransomware_use"] == "Known"

    @patch("patchpoc.tools.cve._cisa_cache", {"vulnerabilities": []})
    def test_not_in_kev(self):
        result = _fetch_cisa_kev("CVE-2024-9999")
        assert result["in_kev"] is False


class TestFetchFromNvd:
    """Tests for _fetch_from_nvd()."""

    @patch("patchpoc.tools.cve._safe_get")
    def test_parses_nvd_response(self, mock_get):
        mock_get.return_value = {
            "vulnerabilities": [{
                "cve": {
                    "id": "CVE-2024-5678",
                    "descriptions": [
                        {"lang": "en", "value": "A serious vulnerability in foo"}
                    ],
                    "published": "2024-03-01",
                    "lastModified": "2024-03-05",
                    "metrics": {
                        "cvssMetricV31": [{
                            "cvssData": {
                                "baseScore": 7.5,
                                "baseSeverity": "HIGH",
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                            }
                        }]
                    },
                    "weaknesses": [{
                        "description": [
                            {"lang": "en", "value": "CWE-476"}
                        ]
                    }],
                    "references": [{"url": "https://example.com"}],
                }
            }]
        }
        result = _fetch_from_nvd("CVE-2024-5678")
        assert result["cve_id"] == "CVE-2024-5678"
        assert result["cvss_score"] == 7.5
        assert "CWE-476" in result["cwes"]

    @patch("patchpoc.tools.cve._safe_get")
    def test_returns_none_on_no_data(self, mock_get):
        mock_get.return_value = None
        assert _fetch_from_nvd("CVE-0000-0000") is None

    @patch("patchpoc.tools.cve._safe_get")
    def test_returns_none_on_empty_vulns(self, mock_get):
        mock_get.return_value = {"vulnerabilities": []}
        assert _fetch_from_nvd("CVE-0000-0001") is None


class TestFetchGithubPocs:
    """Tests for _fetch_github_pocs() (merged pipeline)."""

    @patch("patchpoc.tools.cve._fetch_poc_artifacts", return_value=[])
    @patch("patchpoc.tools.cve._fetch_poc_readme", return_value=None)
    @patch("patchpoc.tools.cve._search_github_repos", return_value=[])
    @patch("patchpoc.tools.cve._fetch_pocs_from_index")
    def test_returns_pocs_from_index(self, mock_index, mock_search, mock_readme, mock_artifacts):
        mock_index.return_value = [
            {
                "url": "https://github.com/attacker/poc1",
                "description": "PoC for CVE-2024-1234",
                "created_at": "2024-02-01",
                "stars": 42,
            },
        ]
        pocs = _fetch_github_pocs("CVE-2024-1234")
        assert len(pocs) == 1
        assert pocs[0]["stars"] == 42

    @patch("patchpoc.tools.cve._fetch_poc_artifacts", return_value=[])
    @patch("patchpoc.tools.cve._fetch_poc_readme", return_value=None)
    @patch("patchpoc.tools.cve._search_github_repos", return_value=[])
    @patch("patchpoc.tools.cve._fetch_pocs_from_index", return_value=[])
    def test_returns_empty_on_no_results(self, mock_index, mock_search, mock_readme, mock_artifacts):
        assert _fetch_github_pocs("CVE-0000-0000") == []

    @patch("patchpoc.tools.cve._fetch_poc_artifacts", return_value=[])
    @patch("patchpoc.tools.cve._fetch_poc_readme", return_value="# PoC\nThis exploits a UAF in parse_input")
    @patch("patchpoc.tools.cve._search_github_repos", return_value=[])
    @patch("patchpoc.tools.cve._fetch_pocs_from_index")
    def test_enriches_with_readme(self, mock_index, mock_search, mock_readme, mock_artifacts):
        mock_index.return_value = [
            {
                "url": "https://github.com/attacker/poc1",
                "description": "CVE-2024-1234 PoC",
                "created_at": "2024-02-01",
                "stars": 5,
            },
        ]
        pocs = _fetch_github_pocs("CVE-2024-1234")
        assert len(pocs) == 1
        assert "readme_excerpt" in pocs[0]
        assert "parse_input" in pocs[0]["readme_excerpt"]

    @patch("patchpoc.tools.cve._fetch_poc_artifacts", return_value=[])
    @patch("patchpoc.tools.cve._fetch_poc_readme", return_value=None)
    @patch("patchpoc.tools.cve._search_github_repos")
    @patch("patchpoc.tools.cve._fetch_pocs_from_index")
    def test_deduplicates_by_url(self, mock_index, mock_search, mock_readme, mock_artifacts):
        mock_index.return_value = [
            {"url": "https://github.com/user/repo", "description": "from index",
             "created_at": "", "stars": 10},
        ]
        mock_search.return_value = [
            {"url": "https://github.com/user/repo", "description": "from search",
             "created_at": "", "stars": 10},
        ]
        pocs = _fetch_github_pocs("CVE-2024-1234")
        assert len(pocs) == 1

    @patch("patchpoc.tools.cve._fetch_poc_artifacts", return_value=[])
    @patch("patchpoc.tools.cve._fetch_poc_readme", return_value=None)
    @patch("patchpoc.tools.cve._search_github_repos")
    @patch("patchpoc.tools.cve._fetch_pocs_from_index")
    def test_merges_both_sources(self, mock_index, mock_search, mock_readme, mock_artifacts):
        mock_index.return_value = [
            {"url": "https://github.com/user/poc1", "description": "index poc",
             "created_at": "", "stars": 5},
        ]
        mock_search.return_value = [
            {"url": "https://github.com/user/poc2", "description": "search poc",
             "created_at": "", "stars": 3},
        ]
        pocs = _fetch_github_pocs("CVE-2024-1234")
        assert len(pocs) == 2
        urls = {p["url"] for p in pocs}
        assert "https://github.com/user/poc1" in urls
        assert "https://github.com/user/poc2" in urls

    @patch(
        "patchpoc.tools.cve._fetch_poc_artifacts",
        return_value=[{"path": "exploit.lua", "content": "collectgarbage('collect')"}],
    )
    @patch("patchpoc.tools.cve._fetch_poc_readme", return_value=None)
    @patch("patchpoc.tools.cve._search_github_repos", return_value=[])
    @patch("patchpoc.tools.cve._fetch_pocs_from_index")
    def test_enriches_with_source_artifacts(
        self, mock_index, mock_search, mock_readme, mock_artifacts,
    ):
        mock_index.return_value = [{
            "url": "https://github.com/user/poc",
            "description": "PoC",
            "created_at": "",
            "stars": 1,
        }]

        pocs = _fetch_github_pocs("CVE-2024-1234")

        assert pocs[0]["artifact_excerpts"][0]["path"] == "exploit.lua"


class TestFetchPocsFromIndex:
    """Tests for _fetch_pocs_from_index()."""

    @patch("patchpoc.tools.cve._safe_get")
    def test_returns_pocs(self, mock_get):
        mock_get.return_value = {
            "pocs": [
                {
                    "html_url": "https://github.com/attacker/poc1",
                    "description": "PoC for CVE-2024-1234",
                    "created_at": "2024-02-01",
                    "stargazers_count": 42,
                },
            ]
        }
        pocs = _fetch_pocs_from_index("CVE-2024-1234")
        assert len(pocs) == 1
        assert pocs[0]["stars"] == 42

    @patch("patchpoc.tools.cve._safe_get")
    def test_returns_empty_on_failure(self, mock_get):
        mock_get.return_value = None
        assert _fetch_pocs_from_index("CVE-0000-0000") == []


class TestSearchGithubRepos:
    """Tests for _search_github_repos()."""

    @patch("patchpoc.tools.cve._get_client")
    def test_returns_repos(self, mock_client):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "items": [
                {
                    "html_url": "https://github.com/researcher/cve-2024-1234",
                    "description": "UAF in parser function",
                    "created_at": "2024-03-01",
                    "stargazers_count": 15,
                },
            ]
        }
        mock_client.return_value.get.return_value = mock_response
        repos = _search_github_repos("CVE-2024-1234")
        assert len(repos) == 1
        assert repos[0]["description"] == "UAF in parser function"

    @patch("patchpoc.tools.cve._get_client")
    def test_returns_empty_on_rate_limit(self, mock_client):
        mock_response = MagicMock()
        mock_response.status_code = 403
        mock_client.return_value.get.return_value = mock_response
        assert _search_github_repos("CVE-2024-1234") == []

    @patch("patchpoc.tools.cve._get_client")
    def test_returns_empty_on_exception(self, mock_client):
        mock_client.return_value.get.side_effect = Exception("connection error")
        assert _search_github_repos("CVE-2024-1234") == []


class TestFetchPocReadme:
    """Tests for _fetch_poc_readme()."""

    @patch("patchpoc.tools.cve._safe_get_text")
    def test_fetches_readme_main(self, mock_text):
        mock_text.side_effect = lambda url: (
            "# CVE PoC\nExploits a UAF in parse_input" if "main" in url else None
        )
        result = _fetch_poc_readme("https://github.com/user/repo")
        assert result is not None
        assert "parse_input" in result

    @patch("patchpoc.tools.cve._safe_get_text")
    def test_fallback_to_master(self, mock_text):
        call_count = 0
        def side_effect(url):
            nonlocal call_count
            call_count += 1
            if "master" in url and "README.md" in url:
                return "# PoC README content"
            return None
        mock_text.side_effect = side_effect
        result = _fetch_poc_readme("https://github.com/user/repo")
        assert result is not None
        assert "PoC README" in result

    @patch("patchpoc.tools.cve._safe_get_text")
    def test_truncates_long_readme(self, mock_text):
        long_content = "A" * 5000
        mock_text.return_value = long_content
        result = _fetch_poc_readme("https://github.com/user/repo")
        assert result is not None
        assert len(result) == 2000  # GITHUB_README_MAX_CHARS

    def test_returns_none_for_empty_url(self):
        assert _fetch_poc_readme("") is None

    def test_returns_none_for_invalid_url(self):
        assert _fetch_poc_readme("not-a-url") is None

    @patch("patchpoc.tools.cve._safe_get_text", return_value=None)
    def test_returns_none_when_no_readme(self, mock_text):
        assert _fetch_poc_readme("https://github.com/user/repo") is None


class TestFetchExploitdb:
    """Tests for _fetch_exploitdb()."""

    @patch("patchpoc.tools.cve._safe_get_text")
    def test_finds_matching_exploit(self, mock_text):
        mock_text.return_value = (
            "id,file,description,date_published,author,platform,type,port,codes\n"
            "12345,exploits/linux/remote/12345.py,Foo RCE,2024-01-01,Researcher,linux,remote,80,CVE-2024-1234;OSVDB-1234\n"
            "12346,exploits/linux/remote/12346.py,Bar LFI,2024-02-01,Someone,linux,remote,80,CVE-2024-9999\n"
        )
        results = _fetch_exploitdb("CVE-2024-1234")
        assert len(results) == 1
        assert results[0]["exploit_id"] == "12345"
        assert "exploit-db.com" in results[0]["url"]

    @patch("patchpoc.tools.cve._safe_get_text")
    def test_returns_empty_no_match(self, mock_text):
        mock_text.return_value = (
            "id,file,description,date_published,author,platform,type,port,codes\n"
            "12346,exploits/linux/remote/12346.py,Bar LFI,2024-02-01,Someone,linux,remote,80,CVE-2024-9999\n"
        )
        assert _fetch_exploitdb("CVE-2024-1234") == []

    @patch("patchpoc.tools.cve._safe_get_text")
    def test_returns_empty_on_failure(self, mock_text):
        mock_text.return_value = None
        assert _fetch_exploitdb("CVE-2024-1234") == []


# ══════════════════════════════════════════════════════════════════════
# Public API tests — full integration with mocked fetchers
# Functions now return dicts directly (no json.dumps wrapping).
# ══════════════════════════════════════════════════════════════════════


class TestGetCveDetail:
    """Tests for get_cve_detail() — returns dict directly."""

    @patch("patchpoc.tools.cve._fetch_exploitdb", return_value=[])
    @patch("patchpoc.tools.cve._fetch_github_pocs", return_value=[])
    @patch("patchpoc.tools.cve._fetch_cisa_kev", return_value={"in_kev": False})
    @patch("patchpoc.tools.cve._fetch_epss", return_value={"epss_score": 0.5, "epss_percentile": 0.85})
    @patch("patchpoc.tools.cve._fetch_cve_from_github")
    def test_success_with_github_data(self, mock_github, mock_epss, mock_kev, mock_pocs, mock_edb):
        mock_github.return_value = TestExtractCveGithubDetails.SAMPLE_CVE_DATA
        result = get_cve_detail("CVE-2024-1234")
        assert result["status"] == "success"
        assert result["detail"]["cve_id"] == "CVE-2024-1234"
        assert result["detail"]["epss_score"] == 0.5
        assert result["detail"]["priority_rating"] in ("A+", "A", "B", "C", "D")

    @patch("patchpoc.tools.cve._fetch_exploitdb", return_value=[])
    @patch("patchpoc.tools.cve._fetch_github_pocs", return_value=[])
    @patch("patchpoc.tools.cve._fetch_cisa_kev", return_value={"in_kev": False})
    @patch("patchpoc.tools.cve._fetch_epss", return_value=None)
    @patch("patchpoc.tools.cve._fetch_from_nvd")
    @patch("patchpoc.tools.cve._fetch_cve_from_github", return_value=None)
    def test_fallback_to_nvd(self, mock_github, mock_nvd, mock_epss, mock_kev, mock_pocs, mock_edb):
        mock_nvd.return_value = {
            "cve_id": "CVE-2024-5678",
            "description": "Test vuln",
            "cvss_score": 7.5,
        }
        result = get_cve_detail("CVE-2024-5678")
        assert result["status"] == "success"
        assert result["detail"]["cvss_score"] == 7.5

    @patch("patchpoc.tools.cve._fetch_from_nvd", return_value=None)
    @patch("patchpoc.tools.cve._fetch_cve_from_github", return_value=None)
    def test_not_found(self, mock_github, mock_nvd):
        result = get_cve_detail("CVE-2099-99999")
        assert result["status"] == "failure"
        assert "not found" in result["error"]

    @patch("patchpoc.tools.cve._fetch_exploitdb", return_value=[])
    @patch("patchpoc.tools.cve._fetch_github_pocs")
    @patch("patchpoc.tools.cve._fetch_cisa_kev", return_value={"in_kev": False})
    @patch("patchpoc.tools.cve._fetch_epss", return_value=None)
    @patch("patchpoc.tools.cve._fetch_cve_from_github")
    def test_poc_intelligence_included(self, mock_github, mock_epss, mock_kev, mock_pocs, mock_edb):
        mock_github.return_value = TestExtractCveGithubDetails.SAMPLE_CVE_DATA
        mock_pocs.return_value = [
            {
                "url": "https://github.com/user/poc",
                "description": "UAF in parse_input via dangling pointer",
                "created_at": "2024-01-01",
                "stars": 10,
                "readme_excerpt": "# PoC\nExploits a UAF in parse_input where the buffer is not anchored.",
            },
        ]
        result = get_cve_detail("CVE-2024-1234")
        assert result["status"] == "success"
        assert "poc_intelligence" in result["detail"]
        assert "parse_input" in result["detail"]["poc_intelligence"]
        assert "README excerpt" in result["detail"]["poc_intelligence"]


class TestGetEpssScore:
    """Tests for get_epss_score() — returns dict directly."""

    @patch("patchpoc.tools.cve._fetch_epss")
    def test_returns_score(self, mock_fetch):
        mock_fetch.return_value = {"epss_score": 0.42, "epss_percentile": 0.75}
        result = get_epss_score("CVE-2024-1234")
        assert result["status"] == "success"
        assert result["epss_score"] == 0.42

    @patch("patchpoc.tools.cve._fetch_epss", return_value=None)
    def test_not_found(self, mock_fetch):
        result = get_epss_score("CVE-2099-99999")
        assert result["status"] == "failure"


class TestGetExploitAvailability:
    """Tests for get_exploit_availability() — returns dict directly."""

    @patch("patchpoc.tools.cve._fetch_cisa_kev", return_value={"in_kev": True})
    @patch("patchpoc.tools.cve._fetch_exploitdb", return_value=[{"exploit_id": "123"}])
    @patch("patchpoc.tools.cve._fetch_github_pocs", return_value=[{"url": "https://github.com/poc"}])
    def test_with_exploits(self, mock_pocs, mock_edb, mock_kev):
        result = get_exploit_availability("CVE-2024-1234")
        assert result["status"] == "success"
        assert result["has_public_exploits"] is True
        assert result["actively_exploited"] is True
        assert result["total_exploit_count"] == 2

    @patch("patchpoc.tools.cve._fetch_cisa_kev", return_value={"in_kev": False})
    @patch("patchpoc.tools.cve._fetch_exploitdb", return_value=[])
    @patch("patchpoc.tools.cve._fetch_github_pocs", return_value=[])
    def test_no_exploits(self, mock_pocs, mock_edb, mock_kev):
        result = get_exploit_availability("CVE-2024-0000")
        assert result["has_public_exploits"] is False
        assert result["total_exploit_count"] == 0


class TestSearchCve:
    """Tests for search_cve() — returns dict directly."""

    @patch("patchpoc.tools.cve._safe_get")
    def test_returns_results(self, mock_get):
        mock_get.return_value = {
            "vulnerabilities": [{
                "cve": {
                    "id": "CVE-2024-1234",
                    "descriptions": [{"lang": "en", "value": "Buffer overflow in foo"}],
                    "published": "2024-01-15",
                    "metrics": {
                        "cvssMetricV31": [{"cvssData": {"baseScore": 8.1}}]
                    },
                }
            }]
        }
        result = search_cve("buffer overflow")
        assert result["status"] == "success"
        assert len(result["results"]) == 1
        assert result["results"][0]["cvss_score"] == 8.1

    @patch("patchpoc.tools.cve._safe_get", return_value=None)
    def test_api_failure(self, mock_get):
        result = search_cve("nonexistent")
        assert result["status"] == "failure"


class TestGetCvePriority:
    """Tests for get_cve_priority() — returns dict directly."""

    @patch("patchpoc.tools.cve._fetch_exploitdb", return_value=[])
    @patch("patchpoc.tools.cve._fetch_github_pocs", return_value=[{"url": "https://github.com/poc"}])
    @patch("patchpoc.tools.cve._fetch_cisa_kev", return_value={"in_kev": False})
    @patch("patchpoc.tools.cve._fetch_epss", return_value={"epss_score": 0.1})
    @patch("patchpoc.tools.cve._fetch_cve_from_github")
    def test_priority_with_exploits(self, mock_github, mock_epss, mock_kev, mock_pocs, mock_edb):
        mock_github.return_value = TestExtractCveGithubDetails.SAMPLE_CVE_DATA
        result = get_cve_priority("CVE-2024-1234")
        assert result["status"] == "success"
        assert result["priority_rating"] == "A+"

    @patch("patchpoc.tools.cve._fetch_exploitdb", return_value=[])
    @patch("patchpoc.tools.cve._fetch_github_pocs", return_value=[])
    @patch("patchpoc.tools.cve._fetch_cisa_kev", return_value={"in_kev": False})
    @patch("patchpoc.tools.cve._fetch_epss", return_value=None)
    @patch("patchpoc.tools.cve._fetch_cve_from_github", return_value=None)
    @patch("patchpoc.tools.cve._fetch_from_nvd", return_value=None)
    def test_priority_d_no_data(self, mock_nvd, mock_github, mock_epss, mock_kev, mock_pocs, mock_edb):
        result = get_cve_priority("CVE-2099-99999")
        assert result["priority_rating"] == "D"


# ══════════════════════════════════════════════════════════════════════
# Web client tests — patchpoc.tools.web_search
# ══════════════════════════════════════════════════════════════════════


class TestWebSearch:
    """Tests for web_client.web_search() using DDGS."""

    @patch("patchpoc.tools.web_search.DDGS")
    def test_returns_results(self, mock_ddgs_cls):
        mock_ddgs = MagicMock()
        mock_ddgs.__enter__ = MagicMock(return_value=mock_ddgs)
        mock_ddgs.__exit__ = MagicMock(return_value=False)
        mock_ddgs.text.return_value = [
            {"title": "Test Result", "href": "https://example.com", "body": "Test snippet"},
        ]
        mock_ddgs_cls.return_value = mock_ddgs

        from patchpoc.tools.web_search import web_search
        result = web_search("test query", max_results=3)
        assert result["status"] == "success"
        assert result["result_count"] == 1
        assert result["results"][0]["title"] == "Test Result"
        assert result["results"][0]["url"] == "https://example.com"

    @patch("patchpoc.tools.web_search.DDGS")
    def test_handles_search_failure(self, mock_ddgs_cls):
        mock_ddgs = MagicMock()
        mock_ddgs.__enter__ = MagicMock(return_value=mock_ddgs)
        mock_ddgs.__exit__ = MagicMock(return_value=False)
        mock_ddgs.text.side_effect = Exception("network error")
        mock_ddgs_cls.return_value = mock_ddgs

        from patchpoc.tools.web_search import web_search
        result = web_search("test query")
        assert result["status"] == "success"
        assert result["result_count"] == 0
        assert result["results"] == []

    @patch("patchpoc.tools.web_search.DDGS")
    def test_clamps_max_results(self, mock_ddgs_cls):
        mock_ddgs = MagicMock()
        mock_ddgs.__enter__ = MagicMock(return_value=mock_ddgs)
        mock_ddgs.__exit__ = MagicMock(return_value=False)
        mock_ddgs.text.return_value = []
        mock_ddgs_cls.return_value = mock_ddgs

        from patchpoc.tools.web_search import web_search
        result = web_search("test", max_results=100)
        assert result["status"] == "success"
        # max_results should be clamped to 10
        mock_ddgs.text.assert_called_once_with("test", max_results=10)


class TestWebFetch:
    """Tests for web_client.web_fetch()."""

    @patch("patchpoc.tools.web_search._get_client")
    def test_fetches_and_strips_html(self, mock_client):
        mock_response = MagicMock()
        mock_response.text = "<html><body><p>Hello World</p></body></html>"
        mock_response.raise_for_status = MagicMock()
        mock_client.return_value.get.return_value = mock_response

        from patchpoc.tools.web_search import web_fetch
        result = web_fetch("https://example.com")
        assert result["status"] == "success"
        assert result["url"] == "https://example.com"
        assert "Hello World" in result["text"]
        assert "<html>" not in result["text"]

    @patch("patchpoc.tools.web_search._get_client")
    def test_handles_fetch_failure(self, mock_client):
        mock_client.return_value.get.side_effect = Exception("timeout")

        from patchpoc.tools.web_search import web_fetch
        result = web_fetch("https://unreachable.example.com")
        assert result["status"] == "success"
        assert result["content_length"] == 0
        assert result["text"] == ""

    @patch("patchpoc.tools.web_search._get_client")
    def test_truncates_to_max_chars(self, mock_client):
        mock_response = MagicMock()
        mock_response.text = "A" * 10000
        mock_response.raise_for_status = MagicMock()
        mock_client.return_value.get.return_value = mock_response

        from patchpoc.tools.web_search import web_fetch
        result = web_fetch("https://example.com", max_chars=1000)
        assert result["content_length"] == 1000

    @patch("patchpoc.tools.web_search._get_client")
    def test_clamps_max_chars(self, mock_client):
        mock_response = MagicMock()
        mock_response.text = "short page"
        mock_response.raise_for_status = MagicMock()
        mock_client.return_value.get.return_value = mock_response

        from patchpoc.tools.web_search import web_fetch
        # max_chars below 500 should be clamped to 500
        result = web_fetch("https://example.com", max_chars=10)
        assert result["status"] == "success"
