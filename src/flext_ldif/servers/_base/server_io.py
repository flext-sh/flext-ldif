"""Base server parse/write I/O operations mixin.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import flext_ldif
from flext_ldif import c, p

if TYPE_CHECKING:
    from collections.abc import MutableSequence
    from typing import Self


class FlextLdifServersBaseIo:
    """Parse/write I/O operations shared by every LDIF server."""

    @staticmethod
    def _ensure_trailing_newline(ldif: str) -> str:
        """Normalize a successful LDIF serialization to one trailing newline.

        Returns:
            The resulting ``str``.

        """
        return ldif if not ldif or ldif.endswith("\n") else f"{ldif}\n"

    def parse_ldif(
        self: Self,
        value: str,
    ) -> p.Result[p.Ldif.ParseResponse]:
        """Parse LDIF text to Entry models.

        Returns:
            The resulting ``p.Result[p.Ldif.ParseResponse]``.

        """
        entry_server = getattr(self, "entry_server", None)
        if entry_server is None:
            return flext_ldif.r[p.Ldif.ParseResponse].fail("Entry server not available")
        detected_server = getattr(self, "server_type", None)
        detected_server_type: c.Ldif.ServerTypes | None = None
        if isinstance(detected_server, c.Ldif.ServerTypes):
            detected_server_type = detected_server
        elif isinstance(detected_server, str):
            try:
                detected_server_type = c.Ldif.ServerTypes(
                    flext_ldif.u.Ldif.normalize_server_type(detected_server),
                )
            except ValueError:
                detected_server_type = None

        def build_parse_response(
            parsed_entries: MutableSequence[p.Ldif.Entry],
        ) -> p.Ldif.ParseResponse:
            for entry in parsed_entries:
                if entry.metadata and detected_server_type is not None:
                    entry.metadata.original_server_type = detected_server_type
            statistics = flext_ldif.m.Ldif.Statistics(
                total_entries=len(parsed_entries),
                processed_entries=len(parsed_entries),
                detected_server_type=detected_server_type,
            )
            return flext_ldif.m.Ldif.ParseResponse.model_validate({
                "entries": parsed_entries,
                "statistics": statistics,
                "detected_server_type": detected_server_type,
            })

        parse_response_result: p.Result[p.Ldif.ParseResponse] = (
            entry_server.parse_server(value).map(build_parse_response)
        )
        return parse_response_result

    def write(
        self: Self,
        entries: MutableSequence[p.Ldif.Entry],
        write_options: p.Ldif.WriteFormatOptions | None = None,
    ) -> p.Result[str]:
        """Write Entry models to LDIF text.

        Returns:
            The resulting ``p.Result[str]``.

        """
        entry_server = getattr(self, "entry_server", None)
        if not entry_server:
            return flext_ldif.r[str].fail("Entry server not available")
        write_result: p.Result[str] = entry_server.write(entries, write_options).map(
            FlextLdifServersBaseIo._ensure_trailing_newline,
        )
        return write_result

    def _execute_parse(
        self: Self,
        ldif_text: str,
    ) -> p.Result[p.Ldif.Entry]:
        """Execute parse operation.

        Returns:
            The resulting ``p.Result[p.Ldif.Entry]``. Failure metadata from
            the underlying parse (error code, data, exception) is preserved
            unchanged.

        """
        parse_result = self.parse_ldif(ldif_text)
        if not parse_result.success:
            return flext_ldif.r[p.Ldif.Entry].from_failure(parse_result)
        entries = flext_ldif.u.Ldif.as_entries(parse_result.unwrap())
        if not entries:
            return flext_ldif.r[p.Ldif.Entry].fail("No entries parsed")
        first_entry = entries[0]
        return flext_ldif.r[p.Ldif.Entry].ok(first_entry)


__all__: list[str] = ["FlextLdifServersBaseIo"]
