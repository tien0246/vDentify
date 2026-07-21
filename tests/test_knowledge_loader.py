"""Tests for just-in-time knowledge retrieval."""

from patchpoc.knowledge_loader import (
    get_codeql_query_reference,
    get_cwe_classification_reference,
    get_cwe_classification_scope,
)


def test_cwe_reference_is_scoped_to_requested_taxonomy_neighborhood():
    reference = get_cwe_classification_reference(["cwe-020", "CWE-476"])

    assert "Candidate: CWE-20" in reference
    assert "Candidate: CWE-476" in reference
    assert "Ancestor chain" in reference
    assert "COMPARISON QUESTIONS" in reference
    assert "pattern-to-CWE decision rule" in reference


def test_cwe_reference_deduplicates_and_ignores_invalid_ids():
    reference = get_cwe_classification_reference(["CWE-20", "CWE-020", "invalid"])

    assert reference.count("Candidate: CWE-20") == 1
    assert "invalid" not in reference


def test_empty_cwe_reference_does_not_invent_candidates():
    assert get_cwe_classification_reference([]) == (
        "No CWE hypotheses were supplied; do not invent a classification."
    )


def test_cwe_scope_contains_candidate_and_related_taxonomy_records():
    scope = get_cwe_classification_scope(["CWE-787"])

    assert "CWE-787" in scope
    assert "CWE-119" in scope
    assert "CWE-125" in scope
    assert "CWE-20" not in scope


def test_codeql_query_reference_is_available():
    reference = get_codeql_query_reference()

    assert "Schema Overview" in reference
    assert "import Binary" in reference
