"""Metric, matching, and statistics tests."""

from __future__ import annotations

import pytest

from patchpoc.benchmark.matching import maximum_matching
from patchpoc.benchmark.metrics import (
    dedupe,
    jaccard,
    macro_f1,
    ndcg_at_k,
    recall_at_k,
    reciprocal_rank,
    score_classification,
    score_function_attribution,
    score_localization,
)
from patchpoc.benchmark.stats import (
    aggregate_metric,
    bootstrap_interval,
    group_means,
    mean,
    rate,
    variation,
)

# --- Maximum bipartite matching ---


def test_matching_pairs_every_left_vertex_when_possible() -> None:
    matching = maximum_matching({"a": ["x"], "b": ["y"]})
    assert matching == {"a": "x", "b": "y"}


def test_matching_never_reuses_a_right_vertex() -> None:
    matching = maximum_matching({"a": ["x"], "b": ["x"], "c": ["x"]})
    assert len(matching) == 1
    assert set(matching.values()) == {"x"}


def test_matching_finds_the_true_maximum_not_a_greedy_one() -> None:
    # A greedy pass that assigns "a" to "x" would strand "b"; the maximum is 2.
    matching = maximum_matching({"a": ["x", "y"], "b": ["x"]})
    assert len(matching) == 2
    assert matching["b"] == "x"
    assert matching["a"] == "y"


def test_matching_handles_a_longer_augmenting_path() -> None:
    adjacency = {"a": ["x"], "b": ["x", "y"], "c": ["y", "z"]}
    matching = maximum_matching(adjacency)
    assert len(matching) == 3
    assert len(set(matching.values())) == 3


def test_matching_is_deterministic() -> None:
    adjacency = {"a": ["x", "y", "z"], "b": ["y", "z"], "c": ["z"]}
    first = maximum_matching(adjacency)
    second = maximum_matching({key: list(reversed(value)) for key, value in adjacency.items()})
    assert first == second


def test_matching_ignores_vertices_with_no_edges() -> None:
    assert maximum_matching({"a": [], "b": ["y"]}) == {"b": "y"}


def test_empty_graph_has_an_empty_matching() -> None:
    assert maximum_matching({}) == {}


# --- Ranking metrics ---


def test_dedupe_keeps_first_occurrence_and_drops_blanks() -> None:
    assert dedupe(["a", "", "b", "a", "c"]) == ("a", "b", "c")


def test_recall_at_k_measures_coverage_of_ground_truth() -> None:
    ranked = ["f1", "f2", "f3", "f4", "f5"]
    assert recall_at_k(ranked, {"f1", "f9"}, 1) == pytest.approx(0.5)
    assert recall_at_k(ranked, {"f1", "f5"}, 5) == pytest.approx(1.0)
    assert recall_at_k(ranked, {"f9"}, 5) == pytest.approx(0.0)


def test_repeated_reports_do_not_consume_rank_positions() -> None:
    # "f2" is the second distinct candidate, so it is inside the top 2 even
    # though three raw entries precede it.
    assert recall_at_k(["f1", "f1", "f1", "f2"], {"f2"}, 2) == pytest.approx(1.0)


def test_padding_with_duplicates_gains_nothing() -> None:
    padded = ["f1"] * 20 + ["hit"]
    assert recall_at_k(padded, {"hit"}, 1) == pytest.approx(0.0)
    assert recall_at_k(padded, {"hit"}, 2) == pytest.approx(1.0)


def test_recall_at_k_rejects_a_non_positive_cutoff() -> None:
    with pytest.raises(ValueError, match="k must be positive"):
        recall_at_k(["a"], {"a"}, 0)


def test_reciprocal_rank_uses_the_first_relevant_position() -> None:
    assert reciprocal_rank(["a", "b", "c"], {"c"}) == pytest.approx(1 / 3)
    assert reciprocal_rank(["a", "b", "c"], {"a", "c"}) == pytest.approx(1.0)
    assert reciprocal_rank(["a", "b"], {"z"}) == pytest.approx(0.0)


def test_ndcg_rewards_a_higher_placement() -> None:
    early = ndcg_at_k(["hit", "miss", "miss"], {"hit"}, 10)
    late = ndcg_at_k(["miss", "miss", "hit"], {"hit"}, 10)
    assert early == pytest.approx(1.0)
    assert late < early


def test_ndcg_is_one_for_a_perfectly_ordered_list() -> None:
    assert ndcg_at_k(["a", "b", "c"], {"a", "b", "c"}, 10) == pytest.approx(1.0)


def test_ndcg_ideal_accounts_for_the_cutoff() -> None:
    relevant = {f"f{index}" for index in range(20)}
    ranked = [f"f{index}" for index in range(20)]
    assert ndcg_at_k(ranked, relevant, 10) == pytest.approx(1.0)


def test_metrics_with_no_ground_truth_are_zero() -> None:
    assert recall_at_k(["a"], set(), 5) == 0.0
    assert reciprocal_rank(["a"], set()) == 0.0
    assert ndcg_at_k(["a"], set(), 10) == 0.0


# --- Localization scoring ---


def test_localization_scores_a_perfect_run() -> None:
    score = score_localization(["target"], {"target"})

    assert score.recall_at_1 == pytest.approx(1.0)
    assert score.reciprocal_rank == pytest.approx(1.0)
    assert score.ndcg_at_10 == pytest.approx(1.0)
    # Nothing was missed, so the unmatched list had no gap to close and its hit
    # rate is undefined rather than zero.
    assert score.unmatched_hit_rate is None
    assert score.relevant_functions == 1


def test_unmatched_list_credits_only_what_ranking_missed() -> None:
    score = score_localization(
        ranked=["found"],
        relevant={"found", "added_by_patch"},
        unmatched=["added_by_patch", "found"],
    )

    assert score.recall_at_10 == pytest.approx(0.5)
    assert score.unmatched_hit_rate == pytest.approx(1.0)


def test_unmatched_hit_rate_is_undefined_when_nothing_was_missed() -> None:
    score = score_localization(["a", "b"], {"a", "b"}, unmatched=["a", "b"])
    assert score.unmatched_hit_rate is None


def test_perfect_localization_is_never_penalised_by_the_unmatched_metric() -> None:
    """A perfect run must not score worse than a half-right one on this metric."""
    perfect = score_localization(["a", "b"], {"a", "b"}, unmatched=[])
    partial = score_localization(["a"], {"a", "b"}, unmatched=["b"])

    assert perfect.recall_at_10 == pytest.approx(1.0)
    assert perfect.unmatched_hit_rate is None
    assert partial.recall_at_10 == pytest.approx(0.5)
    assert partial.unmatched_hit_rate == pytest.approx(1.0)


def test_unmatched_hit_rate_is_partial_when_it_recovers_some() -> None:
    score = score_localization(
        ranked=[], relevant={"a", "b"}, unmatched=["a", "zzz"]
    )
    assert score.unmatched_hit_rate == pytest.approx(0.5)


# --- Function attribution ---


def test_attribution_credits_one_finding_per_affected_function() -> None:
    score = score_function_attribution(["f1", "f1", "f1"], {"f1"})

    assert score.matched == 1
    assert score.reported == 3
    assert score.precision == pytest.approx(1 / 3)
    assert score.recall == pytest.approx(1.0)
    assert score.f1 == pytest.approx(0.5)


def test_attribution_is_perfect_on_an_exact_set() -> None:
    score = score_function_attribution(["f1", "f2"], {"f1", "f2"})
    assert score.f1 == pytest.approx(1.0)


def test_attribution_penalises_a_missed_function() -> None:
    score = score_function_attribution(["f1"], {"f1", "f2"})
    assert score.precision == pytest.approx(1.0)
    assert score.recall == pytest.approx(0.5)


def test_attribution_penalises_an_extra_function() -> None:
    score = score_function_attribution(["f1", "wrong"], {"f1"})
    assert score.precision == pytest.approx(0.5)
    assert score.recall == pytest.approx(1.0)


def test_attribution_of_a_wholly_wrong_report_is_zero() -> None:
    score = score_function_attribution(["wrong"], {"f1"})
    assert score.matched == 0
    assert score.f1 == pytest.approx(0.0)


def test_attribution_with_no_findings_is_zero() -> None:
    score = score_function_attribution([], {"f1"})
    assert score.reported == 0
    assert score.f1 == pytest.approx(0.0)


# --- Classification ---


def test_exact_cwe_match_scores_one() -> None:
    score = score_classification(["CWE-787"], "CWE-787")
    assert score.exact
    assert score.accepted
    assert score.hierarchy_score == pytest.approx(1.0)


def test_cwe_identifiers_are_normalized_before_comparison() -> None:
    score = score_classification(["cwe-0787"], "CWE-787")
    assert score.exact
    assert score.reported_cwes == ("CWE-787",)


def test_an_accepted_ancestor_counts_without_being_exact() -> None:
    score = score_classification(["CWE-119"], "CWE-787", accepted=["CWE-119"])
    assert not score.exact
    assert score.accepted
    assert 0.0 < score.hierarchy_score < 1.0


def test_an_unrelated_cwe_scores_zero() -> None:
    score = score_classification(["CWE-79"], "CWE-476")
    assert not score.exact
    assert not score.accepted
    assert score.hierarchy_score == pytest.approx(0.0)


def test_the_best_reported_cwe_is_credited() -> None:
    score = score_classification(["CWE-79", "CWE-787"], "CWE-787")
    assert score.exact
    assert score.hierarchy_score == pytest.approx(1.0)


def test_classification_without_an_expected_cwe_scores_nothing() -> None:
    score = score_classification(["CWE-787"], "")
    assert not score.exact
    assert score.hierarchy_score == pytest.approx(0.0)


def test_classification_without_any_report_scores_nothing() -> None:
    score = score_classification([], "CWE-787")
    assert score.reported_cwes == ()
    assert not score.accepted


# --- Set similarity and macro F1 ---


def test_jaccard_of_identical_sets_is_one() -> None:
    assert jaccard(["a", "b"], ["b", "a"]) == pytest.approx(1.0)


def test_jaccard_of_disjoint_sets_is_zero() -> None:
    assert jaccard(["a"], ["b"]) == pytest.approx(0.0)


def test_two_empty_finding_sets_agree() -> None:
    assert jaccard([], []) == pytest.approx(1.0)


def test_jaccard_partial_overlap() -> None:
    assert jaccard(["a", "b"], ["b", "c"]) == pytest.approx(1 / 3)


def test_macro_f1_averages_classes_without_weighting() -> None:
    score = macro_f1({"a": (1, 0, 0), "b": (0, 1, 1)})
    assert score == pytest.approx(0.5)


def test_macro_f1_skips_classes_with_no_evidence() -> None:
    assert macro_f1({"a": (1, 0, 0), "empty": (0, 0, 0)}) == pytest.approx(1.0)


def test_macro_f1_of_nothing_is_zero() -> None:
    assert macro_f1({}) == pytest.approx(0.0)


# --- Statistics ---


def test_mean_of_nothing_is_zero() -> None:
    assert mean([]) == 0.0


def test_rate_guards_a_zero_denominator() -> None:
    assert rate(1, 0) == 0.0
    assert rate(1, 4) == pytest.approx(0.25)


def test_variation_needs_two_observations() -> None:
    assert variation([1.0]) == 0.0
    assert variation([]) == 0.0
    assert variation([1.0, 3.0]) == pytest.approx(1.4142135, abs=1e-6)


def test_bootstrap_interval_brackets_the_point_estimate() -> None:
    values = [0.0, 0.25, 0.5, 0.75, 1.0] * 4
    interval = bootstrap_interval(values, resamples=500)

    assert interval.lower <= interval.point <= interval.upper
    assert interval.confidence == pytest.approx(0.95)
    assert interval.samples == 20
    assert interval.resamples == 500


def test_bootstrap_interval_is_reproducible() -> None:
    values = [0.1, 0.4, 0.9, 0.2]
    assert bootstrap_interval(values, resamples=200) == bootstrap_interval(
        values, resamples=200
    )


def test_bootstrap_interval_collapses_for_one_observation() -> None:
    interval = bootstrap_interval([0.7])
    assert interval.lower == interval.upper == pytest.approx(0.7)
    assert interval.resamples == 0


def test_bootstrap_interval_of_constant_values_has_no_width() -> None:
    interval = bootstrap_interval([0.5] * 8, resamples=100)
    assert interval.lower == pytest.approx(0.5)
    assert interval.upper == pytest.approx(0.5)


def test_bootstrap_interval_rejects_an_impossible_confidence() -> None:
    with pytest.raises(ValueError, match="confidence must be"):
        bootstrap_interval([0.1, 0.2], confidence=1.0)


def test_group_means_are_sorted_by_group() -> None:
    assert list(group_means({"b": [1.0], "a": [0.0]})) == ["a", "b"]


def test_macro_average_is_not_dominated_by_a_large_group() -> None:
    observations = {"big": [0.0] * 100, "small": [1.0]}
    aggregate = aggregate_metric("recall", observations, resamples=200)

    assert aggregate.macro.point == pytest.approx(0.5)
    assert aggregate.micro.point == pytest.approx(100 / 101 * 0.0 + 1 / 101)
    assert aggregate.groups == 2
    assert aggregate.observations == 101


def test_aggregate_metric_is_reproducible() -> None:
    observations = {"a": [0.1, 0.9], "b": [0.5]}
    assert aggregate_metric("m", observations, resamples=150) == aggregate_metric(
        "m", observations, resamples=150
    )
