from preprocessor.extractor.argument_positions import signature_positions


def test_position_comes_from_the_signature_not_from_counting():
    """A signature order that differs from the local-variable order still resolves.

    This is the case the mechanism exists for: the decompiler numbered the string
    pointer first, while the signature passes it last. Counting arguments off in
    local-variable order would call it parameter 0.
    """
    positions = signature_positions([
        ("register", 1, 0),
        ("register", 2, 0),
        ("register", 3, 0),
        ("register", 8, 0),
    ])

    assert positions == {
        ("register", 1, 0): 0,
        ("register", 2, 0): 1,
        ("register", 3, 0): 2,
        ("register", 8, 0): 3,
    }


def test_a_location_two_parameters_share_resolves_to_neither():
    positions = signature_positions([
        ("register", 1, 0),
        ("stack", 16),
        ("register", 1, 0),
        ("stack", 32),
    ])

    assert positions == {("stack", 16): 1, ("stack", 32): 3}


def test_a_third_parameter_at_an_ambiguous_location_stays_dropped():
    positions = signature_positions([
        ("register", 1, 0),
        ("register", 1, 0),
        ("register", 1, 0),
        ("stack", 8),
    ])

    assert positions == {("stack", 8): 3}


def test_an_incomparable_location_takes_no_position_and_blocks_none():
    """A scattered location resolves to nothing without displacing its neighbours."""
    positions = signature_positions([
        ("register", 1, 0),
        None,
        ("stack", 16),
    ])

    assert positions == {("register", 1, 0): 0, ("stack", 16): 2}


def test_two_incomparable_locations_do_not_match_each_other():
    positions = signature_positions([None, None])

    assert positions == {}


def test_no_parameters_resolve_to_no_positions():
    assert signature_positions([]) == {}


def test_distinct_register_offsets_are_distinct_locations():
    """A register holding two parameters at different offsets is two locations."""
    positions = signature_positions([("register", 1, 0), ("register", 1, 4)])

    assert positions == {("register", 1, 0): 0, ("register", 1, 4): 1}
