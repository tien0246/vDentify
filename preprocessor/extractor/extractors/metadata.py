import logging

from .base import BaseExtractor

logger = logging.getLogger(__name__)


class MetadataExtractor(BaseExtractor):
    """Extracts database metadata."""

    def extract(self) -> None:
        logger.info("Extracting metadata from %s", self.source_file)

        metadata = self.db.metadata

        meta_id_str = self.eid("meta", str(self.source_file))
        meta_id = self.trap.define_label(meta_id_str)

        self.trap.write_tuple(
            "database_metadata",
            meta_id,
            self.context["file_id"],
            metadata.architecture,
            metadata.bitness,
            metadata.format,
            metadata.md5,
            metadata.sha256,
            hex(metadata.crc32),
            metadata.filesize,
            self.address_id(metadata.base_address),
        )
