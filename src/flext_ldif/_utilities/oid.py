# AUTO-GENERATED FILE — Regenerate with: make check
"""Extracted facade class from FlextLdifUtilities.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_ldif import c

if TYPE_CHECKING:
    from collections.abc import Sequence

    from flext_ldif import p, t


class _FlextLdifUtilitiesOIDOperations:
    """Calls to ``FlextLdifUtilitiesOIDOperations``."""

    @staticmethod
    def extract_from_definition(
        definition: str,
        *,
        patterns: Sequence[t.Ldif.RegexPattern] = (c.Ldif.SCHEMA_OID_CAPTURE_RE,),
        empty_error: str = "",
    ) -> p.Result[str]:
        """Extract OID from schema definition string.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._oid import FlextLdifUtilitiesOIDOperations

        part = FlextLdifUtilitiesOIDOperations
        return part.extract_from_definition(
            definition, patterns=patterns, empty_error=empty_error
        )

    @staticmethod
    def matches_pattern(definition: str, oid_pattern: t.Ldif.RegexPattern) -> bool:
        """Check if schema definition string matches server's OID pattern.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._oid import FlextLdifUtilitiesOIDOperations

        part = FlextLdifUtilitiesOIDOperations
        return part.matches_pattern(definition, oid_pattern)

    @staticmethod
    def validate_format(oid: str) -> p.Result[bool]:
        """Validate OID format against standard numerical dotted notation.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._oid import FlextLdifUtilitiesOIDOperations

        part = FlextLdifUtilitiesOIDOperations
        return part.validate_format(oid)


class FlextLdifUtilitiesOID(_FlextLdifUtilitiesOIDOperations):
    """Facade for oid utilities."""


__all__: list[str] = ["FlextLdifUtilitiesOID"]
