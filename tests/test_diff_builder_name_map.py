from vdentify.tools.diff_builder import _select_candidate_matches, build_function_name_map


def test_build_function_name_map_uses_only_unambiguous_after_names() -> None:
    matches = [
        {"primary_name": "before_a", "secondary_name": "after_a"},
        {"primary_name": "before_b", "secondary_name": "after_b"},
        {"primary_name": "before_c", "secondary_name": "ambiguous"},
        {"primary_name": "before_d", "secondary_name": "ambiguous"},
    ]

    assert build_function_name_map(matches) == {
        "after_a": "before_a",
        "after_b": "before_b",
    }


def test_candidate_selection_keeps_original_changed_function_contract() -> None:
    matches = [
        {
            "primary_address": "0x1000",
            "secondary_address": "0x2000",
            "similarity": 1.0,
            "confidence": 1.0,
        },
        {
            "primary_address": "0x1010",
            "secondary_address": "0x2010",
            "similarity": 0.4,
            "confidence": 0.9,
        },
        {
            "primary_address": "0x1020",
            "secondary_address": "0x2020",
            "similarity": 0.2,
            "confidence": 0.1,
        },
    ]

    selected = _select_candidate_matches(matches, count=None, min_confidence=0.2)

    assert [(item["primary_address"], item["similarity"]) for item in selected] == [
        ("0x1010", 0.4),
    ]
