"""Tests for the vulnerability pattern knowledge base loader."""

from pathlib import Path

import pytest

from patchpoc.knowledge_loader import (
    _KB_DIR,
    _extract_section,
    _extract_title,
    get_available_patterns,
    get_classification_reference,
    get_codeql_query_reference,
    get_indicator_summary,
    get_patch_pattern_reference,
    load_pattern_file,
)


class TestExtractHelpers:
    """Tests for markdown parsing helpers."""

    def test_extract_title(self):
        content = "# Buffer Overflow\n\n## Overview\nSome text."
        assert _extract_title(content) == "Buffer Overflow"

    def test_extract_title_missing(self):
        assert _extract_title("No heading here") == "Unknown"

    def test_extract_section(self):
        content = (
            "# Title\n\n"
            "## Overview\nThis is the overview.\n\n"
            "## CWE Identifiers\n| CWE | Name |\n"
        )
        overview = _extract_section(content, "Overview")
        assert overview == "This is the overview."

    def test_extract_section_last(self):
        content = "## First\nA\n\n## Last\nFinal content here."
        assert _extract_section(content, "Last") == "Final content here."

    def test_extract_section_missing(self):
        assert _extract_section("## Other\ntext", "Nonexistent") == ""


class TestLoadPatternFile:
    """Tests for loading individual knowledge base files."""

    def test_load_existing_file(self):
        data = load_pattern_file("buffer-overflow.md")
        assert data is not None
        assert data["title"] != "Unknown"
        assert "CWE" in data["cwe_ids"]
        assert len(data["indicators"]) > 0
        assert len(data["patch_patterns"]) > 0

    def test_load_nonexistent_file(self):
        assert load_pattern_file("nonexistent.md") is None

    def test_load_all_files(self):
        """Every pattern file in the knowledge base should load successfully."""
        patterns = get_available_patterns()
        assert len(patterns) >= 13, f"Expected 13+ patterns, got {len(patterns)}"

        for filename in patterns:
            data = load_pattern_file(filename)
            assert data is not None, f"Failed to load {filename}"
            assert data["title"] != "Unknown", f"{filename} missing title"
            assert len(data["cwe_ids"]) > 0, f"{filename} missing CWE section"

    def test_all_files_have_required_sections(self):
        """Each file should have all 6 required sections."""
        for filename in get_available_patterns():
            data = load_pattern_file(filename)
            assert data is not None
            for section in ("overview", "cwe_ids", "indicators", "patch_patterns",
                            "cross_function", "exploit_primitives"):
                assert len(data[section]) > 0, (
                    f"{filename} missing or empty section: {section}"
                )


class TestGetAvailablePatterns:
    """Tests for pattern file discovery."""

    def test_returns_list(self):
        patterns = get_available_patterns()
        assert isinstance(patterns, list)

    def test_excludes_readme(self):
        patterns = get_available_patterns()
        assert "README.md" not in patterns

    def test_includes_known_files(self):
        patterns = get_available_patterns()
        expected = {
            "buffer-overflow.md", "use-after-free.md", "out-of-bounds.md",
            "integer-issues.md", "format-string.md", "type-confusion.md",
            "race-conditions.md", "null-pointer-deref.md", "injection.md",
            "auth-bypass.md", "crypto-weaknesses.md", "info-disclosure.md",
            "uninitialized-memory.md",
        }
        assert expected.issubset(set(patterns))


class TestSummaryGenerators:
    """Tests for the summary/reference generators used by agents."""

    def test_indicator_summary_nonempty(self):
        summary = get_indicator_summary()
        assert len(summary) > 100
        assert "VULNERABILITY PATTERN QUICK REFERENCE" in summary

    def test_indicator_summary_contains_cwes(self):
        summary = get_indicator_summary()
        assert "CWE-" in summary

    def test_classification_reference_nonempty(self):
        ref = get_classification_reference()
        assert len(ref) > 100
        assert "VULNERABILITY CLASSIFICATION KNOWLEDGE BASE" in ref

    def test_classification_reference_has_exploit_primitives(self):
        ref = get_classification_reference()
        assert "Exploit Primitives" in ref

    def test_classification_reference_has_cross_function(self):
        ref = get_classification_reference()
        assert "Cross-Function Analysis" in ref

    def test_patch_pattern_reference_nonempty(self):
        ref = get_patch_pattern_reference()
        assert len(ref) > 100
        assert "SECURITY PATCH PATTERN REFERENCE" in ref

    def test_patch_pattern_reference_has_fix_patterns(self):
        ref = get_patch_pattern_reference()
        assert "Fix Patterns" in ref

    def test_codeql_query_reference_nonempty(self):
        ref = get_codeql_query_reference()
        assert len(ref) > 100
        assert "Schema Overview" in ref

    def test_codeql_query_reference_has_security_queries(self):
        ref = get_codeql_query_reference()
        assert "import Binary" in ref
        assert "free" in ref
        assert "memcpy" in ref

    def test_codeql_query_reference_has_classes(self):
        ref = get_codeql_query_reference()
        assert "Function" in ref
        assert "Call" in ref
        assert "DecompiledCode" in ref
