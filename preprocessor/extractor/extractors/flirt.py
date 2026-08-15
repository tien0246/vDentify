"""Write custom FLIRT selection and function-name provenance."""

import logging

from .base import BaseExtractor

logger = logging.getLogger(__name__)


class FlirtProvenanceExtractor(BaseExtractor):
    def extract(self) -> None:
        applications = self.context["flirt_applications"]
        if not applications:
            return

        logger.info("Extracting custom FLIRT provenance from %s", self.source_file)
        for application in applications:
            candidate = application.candidate
            application_id = self.trap.define_label(
                self.eid("flirt_application", candidate.sha256),
            )
            self.trap.write_tuple(
                "flirt_signature_applications",
                application_id,
                self.context["input_id"],
                candidate.repository_commit,
                candidate.relative_path,
                candidate.sha256,
                candidate.library_family,
                candidate.artifact,
                candidate.package_version,
                len(application.probe_matches),
                len(application.apply_matches),
                application.selection_reason,
                application.confidence,
            )
            for match in application.function_matches:
                if match.address not in self.context["function_addresses"]:
                    msg = (
                        f"FLIRT provenance references an unextracted function: "
                        f"{match.address:#x}"
                    )
                    raise RuntimeError(
                        msg,
                    )
                function_id = self.trap.define_label(self.eid("func", match.address))
                match_id = self.trap.define_label(
                    self.eid("flirt_match", candidate.sha256, match.address),
                )
                self.trap.write_tuple(
                    "flirt_function_matches",
                    match_id,
                    application_id,
                    function_id,
                    match.name,
                    match.library_name,
                )
