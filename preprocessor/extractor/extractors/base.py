"""Base class for all binary extractors."""


class BaseExtractor:
    """Base class providing shared state and utilities for extractors."""

    def __init__(self, db, trap, source_file, context):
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

    def eid(self, kind, *parts):
        """Build a unique entity ID string for TRAP label generation."""
        return f"{self.source_file}:{kind}:" + ":".join(map(str, parts))

    def extract(self):
        """Run the extraction. Subclasses must implement this."""
        raise NotImplementedError("Subclasses must implement extract()")
