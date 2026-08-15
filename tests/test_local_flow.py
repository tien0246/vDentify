from preprocessor.extractor.local_flow import (
    AccessMode,
    LocalDefUseBuilder,
    StorageAccess,
)


def _access(
    operand_id: str,
    mode: AccessMode,
    storage_key: str = "0",
) -> StorageAccess:
    return StorageAccess(
        operand_id=operand_id,
        storage_kind="register",
        storage_key=storage_key,
        mode=mode,
    )


def test_nearest_definition_reaches_uses_until_overwritten():
    builder = LocalDefUseBuilder()
    builder.begin_block()

    assert builder.process_instruction([_access("definition-1", "definition")]) == []
    first_edges = builder.process_instruction([_access("use-1", "use")])
    second_edges = builder.process_instruction([_access("use-2", "use")])
    assert builder.process_instruction([_access("definition-2", "definition")]) == []
    final_edges = builder.process_instruction([_access("use-3", "use")])

    assert [
        (edge.index, edge.definition_operand_id, edge.use_operand_id)
        for edge in [*first_edges, *second_edges, *final_edges]
    ] == [
        (0, "definition-1", "use-1"),
        (1, "definition-1", "use-2"),
        (2, "definition-2", "use-3"),
    ]


def test_instruction_uses_precede_its_definitions():
    builder = LocalDefUseBuilder()
    builder.begin_block()
    builder.process_instruction([_access("previous-definition", "definition")])

    edges = builder.process_instruction(
        [
            _access("new-definition", "definition"),
            _access("same-instruction-use", "use"),
        ],
    )

    assert len(edges) == 1
    assert edges[0].definition_operand_id == "previous-definition"


def test_all_definitions_at_nearest_instruction_reach_use():
    builder = LocalDefUseBuilder()
    builder.begin_block()
    builder.process_instruction(
        [
            _access("definition-1", "definition"),
            _access("definition-2", "definition"),
        ],
    )

    edges = builder.process_instruction([_access("use", "use")])

    assert [edge.definition_operand_id for edge in edges] == [
        "definition-1",
        "definition-2",
    ]


def test_block_boundary_clears_definitions_but_preserves_dense_edge_indexes():
    builder = LocalDefUseBuilder()
    builder.begin_block()
    builder.process_instruction([_access("block-1-definition", "definition")])
    first_edges = builder.process_instruction([_access("block-1-use", "use")])

    builder.begin_block()
    assert builder.process_instruction([_access("unresolved-use", "use")]) == []
    builder.process_instruction([_access("block-2-definition", "definition")])
    second_edges = builder.process_instruction([_access("block-2-use", "use")])

    assert [edge.index for edge in [*first_edges, *second_edges]] == [0, 1]
