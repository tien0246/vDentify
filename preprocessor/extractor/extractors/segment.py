import logging

from .base import BaseExtractor

logger = logging.getLogger(__name__)


class SegmentExtractor(BaseExtractor):
    """Extracts segment information."""

    def extract(self) -> None:
        logger.info("Extracting segments from %s", self.source_file)
        from ida_domain.segments import SegmentPermissions

        for seg in self.segments.get_all():
            seg_id_str = self.eid("seg", seg.start_ea)
            seg_id = self.trap.define_label(seg_id_str)

            seg_name = self.segments.get_name(seg)
            seg_start = self.address_id(seg.start_ea)
            seg_end = self.address_id(seg.end_ea)
            permissions = int(seg.perm)

            self.trap.write_tuple(
                "segments",
                seg_id,
                self.context["file_id"],
                seg_name,
                seg_start,
                seg_end,
                permissions,
            )
            if permissions & SegmentPermissions.EXEC:
                self.context["executable_segments"].append((seg.start_ea, seg.end_ea))
