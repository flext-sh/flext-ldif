# AUTO-GENERATED FILE — Regenerate with: make check
"""Extracted facade class from FlextLdifUtilities.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_ldif import c

if TYPE_CHECKING:
    from collections.abc import MutableSequence

    from flext_ldif import p


class _FlextLdifUtilitiesWriterChars:
    """Calls to ``FlextLdifUtilitiesWriterChars``."""

    @staticmethod
    def needs_base64_encoding(value: str, *, check_trailing_space: bool = True) -> bool:
        """Check if value needs base64 encoding per RFC 2849 §2.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._writer import FlextLdifUtilitiesWriterChars

        part = FlextLdifUtilitiesWriterChars
        return part.needs_base64_encoding(
            value, check_trailing_space=check_trailing_space
        )


class _FlextLdifUtilitiesWriterFold:
    """Calls to ``FlextLdifUtilitiesWriterFold``."""

    @staticmethod
    def fold_aci_layout(line: str) -> MutableSequence[str]:
        """Fold an ``aci:`` line at its aligned-layout boundaries.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._writer import FlextLdifUtilitiesWriterFold

        part = FlextLdifUtilitiesWriterFold
        return part.fold_aci_layout(line)

    @staticmethod
    def fold_line(
        line: str,
        width: int = c.Ldif.LINE_FOLD_WIDTH,
    ) -> MutableSequence[str]:
        """Fold long LDIF line according to RFC 2849 §3.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._writer import FlextLdifUtilitiesWriterFold

        part = FlextLdifUtilitiesWriterFold
        return part.fold_line(line, width)


class _FlextLdifUtilitiesWriterSchema:
    """Calls to ``FlextLdifUtilitiesWriterSchema``."""

    @staticmethod
    def add_attribute_flags(
        attr_data: p.Ldif.SchemaAttribute,
        parts: MutableSequence[str],
    ) -> None:
        """Add flags to attribute parts list."""
        from flext_ldif._utilities._writer import FlextLdifUtilitiesWriterSchema

        part = FlextLdifUtilitiesWriterSchema
        part.add_attribute_flags(attr_data, parts)

    @staticmethod
    def add_attribute_matching_rules(
        attr_data: p.Ldif.SchemaAttribute,
        parts: MutableSequence[str],
    ) -> None:
        """Add matching rules to attribute parts list."""
        from flext_ldif._utilities._writer import FlextLdifUtilitiesWriterSchema

        part = FlextLdifUtilitiesWriterSchema
        part.add_attribute_matching_rules(attr_data, parts)

    @staticmethod
    def add_attribute_syntax(
        attr_data: p.Ldif.SchemaAttribute,
        parts: MutableSequence[str],
    ) -> None:
        """Add syntax and length to attribute parts list."""
        from flext_ldif._utilities._writer import FlextLdifUtilitiesWriterSchema

        part = FlextLdifUtilitiesWriterSchema
        part.add_attribute_syntax(attr_data, parts)

    @staticmethod
    def finalize_ldif_text(ldif_lines: MutableSequence[str]) -> str:
        """Join LDIF lines and ensure proper trailing newline.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._writer import FlextLdifUtilitiesWriterSchema

        part = FlextLdifUtilitiesWriterSchema
        return part.finalize_ldif_text(ldif_lines)


class FlextLdifUtilitiesWriter(
    _FlextLdifUtilitiesWriterChars,
    _FlextLdifUtilitiesWriterFold,
    _FlextLdifUtilitiesWriterSchema,
):
    """Facade for writer utilities."""


__all__: list[str] = ["FlextLdifUtilitiesWriter"]
