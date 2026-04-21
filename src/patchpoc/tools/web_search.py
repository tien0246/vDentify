"""Web search and fetch client — DuckDuckGo search + page text extraction.

Provides deterministic web search and page fetching for the analysis
pipeline. Used for feature context resolution (mapping decompiled
function names to real-world application features).

Uses the ``duckduckgo-search`` (DDGS) package for reliable, structured
search results instead of fragile HTML scraping.
"""

from __future__ import annotations

import logging
import re

import httpx
from duckduckgo_search import DDGS

logger = logging.getLogger(__name__)

TIMEOUT = 30.0

_client: httpx.Client | None = None


def _get_client() -> httpx.Client:
    global _client
    if _client is None or _client.is_closed:
        _client = httpx.Client(timeout=TIMEOUT, follow_redirects=True)
    return _client


def web_search(query: str, max_results: int = 5) -> dict:
    """Search the web using DuckDuckGo via the DDGS package.

    Returns a dict with status, query, result_count, and results list.
    Each result has title, url, snippet.
    """
    max_results = max(1, min(max_results, 10))
    logger.info("web_search(query='%s', max_results=%d)", query, max_results)

    results: list[dict] = []
    try:
        with DDGS() as ddgs:
            for r in ddgs.text(query, max_results=max_results):
                results.append({
                    "title": r.get("title", ""),
                    "url": r.get("href", ""),
                    "snippet": r.get("body", ""),
                })
    except Exception as e:
        logger.warning("DuckDuckGo search failed for '%s': %s", query, e)

    logger.info("web_search: %d results for '%s'", len(results), query)
    return {
        "status": "success",
        "query": query,
        "result_count": len(results),
        "results": results,
    }


def web_fetch(url: str, max_chars: int = 4000) -> dict:
    """Fetch and extract text content from a web page.

    Returns a dict with status, url, content_length, and text.
    """
    max_chars = max(500, min(max_chars, 20000))
    logger.info("web_fetch(url='%s', max_chars=%d)", url, max_chars)

    text = ""
    try:
        resp = _get_client().get(
            url,
            headers={"User-Agent": "Mozilla/5.0 (compatible; PatchPOC/1.0)"},
            timeout=15.0,
        )
        resp.raise_for_status()
        html = resp.text

        text = re.sub(r"<script[^>]*>.*?</script>", "", html, flags=re.DOTALL)
        text = re.sub(r"<style[^>]*>.*?</style>", "", text, flags=re.DOTALL)
        text = re.sub(r"<[^>]+>", " ", text)
        text = re.sub(r"\s+", " ", text).strip()
        text = text[:max_chars]
    except Exception as e:
        logger.warning("Page fetch failed for %s: %s", url, e)

    logger.info("web_fetch: %d chars from %s", len(text), url)
    return {
        "status": "success",
        "url": url,
        "content_length": len(text),
        "text": text,
    }
