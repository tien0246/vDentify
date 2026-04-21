import logging
from .base import BaseExtractor

class MetadataExtractor(BaseExtractor):
    """Extracts database metadata."""
    def extract(self):
        logging.info(f"Extracting metadata from {self.source_file}")
        
        file_id = self.context.get('file_id')
        if not file_id:
            file_id_str = str(self.source_file.resolve())
            file_id = self.trap.define_label(file_id_str, "file")
            self.trap.write_tuple("files", file_id, file_id_str)
            self.context['file_id'] = file_id

        metadata = self.db.metadata
        
        meta_id_str = self.eid('meta', str(self.source_file))
        meta_id = self.trap.define_label(meta_id_str, "database_metadata")

        self.trap.write_tuple(
            "database_metadata",
            meta_id,
            file_id,
            metadata.architecture,
            metadata.bitness,
            metadata.format,
            metadata.md5,
            metadata.sha256,
            hex(metadata.crc32),
            metadata.filesize,
            hex(metadata.base_address)
        )