"""Database metadata extractor."""

import logging

from .base import BaseExtractor

logger = logging.getLogger(__name__)


class MetadataExtractor(BaseExtractor):
    """Extracts binary metadata: architecture, bitness, format, hashes."""

    def extract(self):
        logger.info(f"Extracting metadata from {self.source_file}")

        file_id = self.context.get("file_id")
        if not file_id:
            file_id_str = str(self.source_file.resolve())
            file_id = self.trap.define_label(file_id_str, "file")
            self.trap.write_tuple("files", file_id, file_id_str)
            self.context["file_id"] = file_id

        metadata = self.db.metadata
        meta_id = self.trap.define_label(
            self.eid("meta", str(self.source_file)), "database_metadata"
        )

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
            hex(metadata.base_address),
        )