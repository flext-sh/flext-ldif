"""Writer service for LDIF output orchestration.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

import flext_ldif
from flext_ldif import p
from flext_ldif.services import FlextLdifServer

if TYPE_CHECKING:
    from collections.abc import Sequence


if TYPE_CHECKING:
    from os import PathLike


class FlextLdifWriter(FlextLdifServer):
    """LDIF writer orchestrator over the server server registry."""

    def write(
        self,
        entries: Sequence[p.Ldif.Entry] | p.Ldif.ParseResponse,
        *,
        server_type: str | None = None,
        format_options: p.Ldif.WriteFormatOptions | None = None,
    ) -> p.Result[p.Ldif.WriteResponse]:
        """Write entries to LDIF text and return canonical write metadata.

        Returns:
            The resulting ``p.Result[p.Ldif.WriteResponse]``.

        """
        batch = (
            entries.entries
            if isinstance(
                entries, (flext_ldif.m.Ldif.ParseResponse, p.Ldif.ParseResponse)
            )
            else entries
        )
        content_result = self.write_to_string(
            batch,
            server_type=server_type,
            format_options=format_options,
        )
        if content_result.failure:
            return flext_ldif.r[p.Ldif.WriteResponse].from_failure(content_result)
        return flext_ldif.r[p.Ldif.WriteResponse].ok(
            flext_ldif.m.Ldif.WriteResponse(
                content=content_result.value,
                statistics=flext_ldif.m.Ldif.Statistics(
                    total_entries=flext_ldif.u.count(batch),
                    processed_entries=flext_ldif.u.count(batch),
                ),
            ),
        )

    def write_ldif_file(
        self,
        entries: Sequence[p.Ldif.Entry] | p.Ldif.ParseResponse,
        path: PathLike[str],
        *,
        server_type: str | None = None,
        format_options: p.Ldif.WriteFormatOptions | None = None,
    ) -> p.Result[p.Ldif.WriteResponse]:
        """Write entries to an LDIF file and return canonical write metadata.

        Relative paths use the current directory without resolving symbolic links.

        Returns:
            The resulting ``p.Result[p.Ldif.WriteResponse]``.

        """
        batch = (
            entries.entries
            if isinstance(
                entries, (flext_ldif.m.Ldif.ParseResponse, p.Ldif.ParseResponse)
            )
            else entries
        )
        content_result = self.write_to_string(
            batch,
            server_type=server_type,
            format_options=format_options,
        )
        if content_result.failure:
            return flext_ldif.r[p.Ldif.WriteResponse].from_failure(content_result)
        ldif_content = content_result.value
        write = flext_ldif.u.Cli.atomic_write_text_file(
            Path(path).absolute(), ldif_content
        )
        if write.failure:
            return flext_ldif.r[p.Ldif.WriteResponse].from_failure(write)
        return flext_ldif.r[p.Ldif.WriteResponse].ok(
            flext_ldif.m.Ldif.WriteResponse(
                content=ldif_content,
                output_path=str(path),
                statistics=flext_ldif.m.Ldif.Statistics(
                    total_entries=flext_ldif.u.count(batch),
                    processed_entries=flext_ldif.u.count(batch),
                ),
            ),
        )

    def write_to_string(
        self,
        entries: Sequence[p.Ldif.Entry] | p.Ldif.ParseResponse,
        server_type: str | None = None,
        format_options: p.Ldif.WriteFormatOptions | None = None,
    ) -> p.Result[str]:
        """Write entries to LDIF text through the selected base server.

        Returns:
            The resulting ``p.Result[str]``.

        """
        effective_server_type = (
            self._get_effective_server_type_value()
            if server_type is None
            else server_type
        )
        batch = (
            entries.entries
            if isinstance(
                entries, (flext_ldif.m.Ldif.ParseResponse, p.Ldif.ParseResponse)
            )
            else entries
        )
        request = flext_ldif.m.Ldif.WriteRequest(
            entries=list(batch),
            format_options=format_options,
        )
        return self.server(effective_server_type).flat_map(
            lambda server: server.write(
                list[p.Ldif.Entry](request.entries), request.format_options
            )
        )


__all__: list[str] = ["FlextLdifWriter"]
