"""Maximum bipartite matching for function-level scoring.

Function-level precision and recall must not double-count. If a run reports
three findings that all name the same affected function, that is one correct
attribution, not three; and if one finding could be credited against either of
two affected functions, only one credit exists. Maximum bipartite matching
resolves both cases exactly, where a greedy pass would over- or under-count
depending on iteration order.

Hopcroft-Karp is used so the result is the true maximum rather than a
locally-greedy approximation, and every iteration order is sorted so the chosen
matching is reproducible.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping

INFINITY = float("inf")


def maximum_matching(
    adjacency: Mapping[str, Iterable[str]],
) -> dict[str, str]:
    """Return a maximum matching of ``left -> right`` for a bipartite graph.

    ``adjacency`` maps each left vertex to the right vertices it may pair with.
    The returned mapping contains one entry per matched left vertex. Ties are
    broken by sorted order, so the same graph always yields the same matching.
    """
    left_vertices = sorted(adjacency)
    edges: dict[str, list[str]] = {
        left: sorted(set(adjacency[left])) for left in left_vertices
    }

    match_left: dict[str, str] = {}
    match_right: dict[str, str] = {}

    while True:
        distance = _breadth_first_layers(left_vertices, edges, match_left, match_right)
        if distance is None:
            break
        progressed = False
        for left in left_vertices:
            if left not in match_left and _augment(
                left, edges, match_left, match_right, distance
            ):
                progressed = True
        if not progressed:
            break

    return dict(sorted(match_left.items()))


def _breadth_first_layers(
    left_vertices: list[str],
    edges: dict[str, list[str]],
    match_left: dict[str, str],
    match_right: dict[str, str],
) -> dict[str, float] | None:
    """Layer free left vertices by distance; return ``None`` when none can grow."""
    distance: dict[str, float] = {}
    queue: list[str] = []
    for left in left_vertices:
        if left not in match_left:
            distance[left] = 0.0
            queue.append(left)
        else:
            distance[left] = INFINITY

    found = False
    head = 0
    while head < len(queue):
        left = queue[head]
        head += 1
        for right in edges[left]:
            partner = match_right.get(right)
            if partner is None:
                found = True
                continue
            if distance[partner] == INFINITY:
                distance[partner] = distance[left] + 1
                queue.append(partner)

    return distance if found else None


def _augment(
    left: str,
    edges: dict[str, list[str]],
    match_left: dict[str, str],
    match_right: dict[str, str],
    distance: dict[str, float],
) -> bool:
    """Follow one augmenting path from ``left``, flipping the matching along it."""
    for right in edges[left]:
        partner = match_right.get(right)
        if partner is None or (
            distance[partner] == distance[left] + 1
            and _augment(partner, edges, match_left, match_right, distance)
        ):
            match_left[left] = right
            match_right[right] = left
            return True
    distance[left] = INFINITY
    return False
