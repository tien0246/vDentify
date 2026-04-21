class BaseExtractor:
    """Base class for extractors."""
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
        return f"{self.source_file}:{kind}:" + ":".join(map(str, parts))

    def extract(self):
        raise NotImplementedError("Subclasses must implement this method.")
