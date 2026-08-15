from dataclasses import dataclass
from typing import Literal

AccessMode = Literal["definition", "use"]
StorageKind = Literal["register", "stack", "address"]


@dataclass(frozen=True)
class StorageAccess:
    operand_id: str
    storage_kind: StorageKind
    storage_key: str
    mode: AccessMode


@dataclass(frozen=True)
class DefUseEdge:
    index: int
    definition_operand_id: str
    use_operand_id: str
    storage_kind: StorageKind
    storage_key: str


class LocalDefUseBuilder:
    """Build exact same-block def-use edges in microcode instruction order."""

    def __init__(self) -> None:
        self._definitions: dict[tuple[StorageKind, str], tuple[str, ...]] = {}
        self.edge_count = 0

    def begin_block(self) -> None:
        self._definitions.clear()

    def process_instruction(self, accesses: list[StorageAccess]) -> list[DefUseEdge]:
        edges: list[DefUseEdge] = []
        for access in accesses:
            if access.mode != "use":
                continue
            storage = (access.storage_kind, access.storage_key)
            for definition_operand_id in self._definitions.get(storage, ()):
                edges.append(
                    DefUseEdge(
                        index=self.edge_count,
                        definition_operand_id=definition_operand_id,
                        use_operand_id=access.operand_id,
                        storage_kind=access.storage_kind,
                        storage_key=access.storage_key,
                    ),
                )
                self.edge_count += 1

        instruction_definitions: dict[tuple[StorageKind, str], list[str]] = {}
        for access in accesses:
            if access.mode == "definition":
                instruction_definitions.setdefault(
                    (access.storage_kind, access.storage_key), [],
                ).append(access.operand_id)
        for storage, operand_ids in instruction_definitions.items():
            self._definitions[storage] = tuple(operand_ids)
        return edges
