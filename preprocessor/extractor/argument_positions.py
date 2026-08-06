"""Signature position for a decompiler local variable, resolved by storage.

The decompiler's local-variable list is not the parameter list. It numbers arguments
and locals together in its own order, which does not track the calling convention, so
counting the arguments off in that order names the wrong parameter whenever the two
orders disagree. The function signature carries the parameters in order together with
the storage each one arrives in, and that storage is what identifies a local variable
as the parameter it holds.

This module holds the matching itself, free of any decompiler type, so the extractor
supplies comparable location identities and this decides which position each one owns.
"""

from collections.abc import Hashable, Iterable

LocationKey = Hashable
"""A comparable identity for one argument's storage.

``None`` stands for a location the extractor cannot compare — a scattered or custom
location — and never matches anything, including another such location.
"""


def signature_positions(
    location_keys: Iterable[LocationKey | None],
) -> dict[LocationKey, int]:
    """Map each parameter's storage identity to its position in the signature.

    ``location_keys`` is the signature's parameter locations in signature order.

    A storage identity carried by two parameters identifies neither, so it resolves to
    no position rather than to the first parameter holding it. Resolving it to the
    first would put a real position on a variable the evidence does not place there,
    which is the failure this whole mechanism exists to prevent.
    """
    positions: dict[LocationKey, int] = {}
    ambiguous: set[LocationKey] = set()
    for index, key in enumerate(location_keys):
        if key is None:
            continue
        if key in positions:
            ambiguous.add(key)
            continue
        positions[key] = index
    for key in ambiguous:
        del positions[key]
    return positions
