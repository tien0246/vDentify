import hashlib
from enum import IntEnum

from ida_domain.types import TypeAttr


class TypeKind(IntEnum):
    UNKNOWN = 0
    VOID = 1
    POINTER = 2
    ARRAY = 3
    FUNCTION = 4
    STRUCT = 5
    UNION = 6
    ENUM = 7
    BOOLEAN = 8
    BITFIELD = 9
    FLOATING = 10
    INTEGER = 11
    OTHER = 12


class BaseExtractor:
    """Base class for extractors."""

    def __init__(self, db, trap, source_file, context) -> None:
        self.db = db
        self.trap = trap
        self.source_file = source_file
        self.context = context
        self.functions = self.db.functions
        self.segments = self.db.segments
        self.instructions = self.db.instructions
        self.names = self.db.names
        self.strings = self.db.strings
        self.xrefs = self.db.xrefs
        self.imports = self.db.imports

    def eid(self, kind, *parts) -> tuple:
        return (self.source_file, kind, *parts)

    def function_at(self, address):
        if address is None or not self.db.is_valid_ea(address):
            return None
        return self.functions.get_at(address)

    def iter_functions(self):
        """Yield fresh function wrappers without retaining them globally."""
        for address in sorted(self.context["function_addresses"]):
            function = self.functions.get_at(address)
            if function is None:
                msg = f"Function disappeared at {address:#x}"
                raise RuntimeError(msg)
            yield function

    def address_id(self, address):
        if address is None or address < 0 or address == 0xffffffffffffffff:
            return 0

        address_id, is_new = self.trap.define_label_once(
            self.eid("address", address),
        )
        if is_new:
            canonical_value = f"0x{address:016x}"
            self.trap.write_tuple(
                "addresses", address_id, self.context["file_id"], canonical_value,
            )
        return address_id

    def type_id(self, type_info):
        is_empty = type_info is None or type_info.empty()
        spelling = "" if is_empty else type_info.dstr()
        type_key = "<unknown>" if is_empty else self._type_key(type_info, spelling)
        if is_empty:
            kind = TypeKind.UNKNOWN
            name = ""
            size = -1
            details = None
        else:
            details = self.db.types.get_details(type_info)
            kind = self._type_kind(details.attributes)
            name = details.name or ""
            size = self._safe_size(details.size)

        entity_id, is_new = self.trap.define_label_once(
            self.eid("type", type_key),
        )
        if not is_new:
            return entity_id
        self.trap.write_tuple(
            "types", entity_id, self.context["file_id"], name, spelling,
            kind.value, size,
        )
        if details is not None:
            self._write_type_details(
                entity_id, type_key, type_info, kind, details,
            )
        return entity_id

    @staticmethod
    def _safe_size(size) -> int:
        return size if 0 <= size <= 0x7fffffff else -1

    @staticmethod
    def _type_key(type_info, spelling):
        serialized = type_info.serialize()
        if serialized is None:
            return f"text:{spelling}"

        digest = hashlib.sha256()
        for part in serialized:
            if part is not None:
                digest.update(part)
            digest.update(b"\0")
        return digest.hexdigest()

    def _write_type_details(self, entity_id, type_key, type_info, kind, details) -> None:
        attributes = details.attributes
        self.trap.write_tuple(
            "type_qualifiers",
            entity_id,
            1 if TypeAttr.CONST in attributes else 0,
            1 if TypeAttr.VOLATILE in attributes else 0,
        )

        if kind == TypeKind.POINTER and details.ptr is not None:
            target = self.db.types.get_pointed_type(type_info)
            if target is not None and not target.empty():
                self.trap.write_tuple(
                    "pointer_type_targets", entity_id, self.type_id(target),
                )
        elif kind == TypeKind.ARRAY and details.array is not None:
            element_type = type_info.get_array_element()
            self.trap.write_tuple(
                "array_type_elements", entity_id,
                self.type_id(element_type), type_info.get_array_nelems(),
            )
        elif kind == TypeKind.FUNCTION and details.func is not None:
            return_type = self.db.types.get_return_type(type_info)
            if return_type is not None:
                self.trap.write_tuple(
                    "function_type_returns", entity_id,
                    self.type_id(return_type),
                )
            for argument in self.db.types.get_func_arguments(type_info):
                parameter_id = self.trap.define_label(
                    self.eid(
                        "function_type_parameter", type_key, argument.index,
                    ),
                )
                self.trap.write_tuple(
                    "function_type_parameters", parameter_id, entity_id,
                    argument.index, argument.name, self.type_id(argument.type),
                )
        elif kind in (TypeKind.STRUCT, TypeKind.UNION) and details.udt is not None:
            for index, member in enumerate(self.db.types.get_udt_members(type_info)):
                member_id = self.trap.define_label(
                    self.eid("type_member", type_key, index),
                )
                self.trap.write_tuple(
                    "type_members", member_id, entity_id, index, member.name,
                    self.type_id(member.type), member.offset,
                    self._safe_size(member.size),
                )
                if member.is_bitfield:
                    self.trap.write_tuple(
                        "bitfield_members", member_id,
                        member.bit_offset, member.bit_size,
                    )
        elif kind == TypeKind.ENUM and details.enum is not None:
            for index, member in enumerate(self.db.types.get_enum_members(type_info)):
                member_id = self.trap.define_label(
                    self.eid("enum_member", type_key, index),
                )
                self.trap.write_tuple(
                    "enum_members", member_id, entity_id, index,
                    member.name, str(member.value),
                )

    @staticmethod
    def _type_kind(attributes):
        categories = (
            (TypeAttr.VOID, TypeKind.VOID),
            (TypeAttr.PTR, TypeKind.POINTER),
            (TypeAttr.ARRAY, TypeKind.ARRAY),
            (TypeAttr.FUNC, TypeKind.FUNCTION),
            (TypeAttr.STRUCT, TypeKind.STRUCT),
            (TypeAttr.UNION, TypeKind.UNION),
            (TypeAttr.ENUM, TypeKind.ENUM),
            (TypeAttr.BOOL, TypeKind.BOOLEAN),
            (TypeAttr.BITFIELD, TypeKind.BITFIELD),
            (TypeAttr.FLOATING, TypeKind.FLOATING),
            (TypeAttr.INTEGRAL, TypeKind.INTEGER),
            (TypeAttr.UNKNOWN, TypeKind.UNKNOWN),
        )
        return next(
            (kind for attribute, kind in categories if attribute in attributes),
            TypeKind.OTHER,
        )

    def extract(self) -> None:
        msg = "Subclasses must implement this method."
        raise NotImplementedError(msg)
