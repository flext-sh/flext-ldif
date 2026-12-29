# AUTO-GENERATED FILE — Regenerate with: make check
"""Extracted facade class from FlextLdifUtilities.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from flext_ldif._models import FlextLdifModelsDomainSchema


class _FlextLdifUtilitiesObjectClassFix:
    """Calls to ``FlextLdifUtilitiesObjectClassFix``."""

    @staticmethod
    def fix_kind_mismatch(
        schema_oc: FlextLdifModelsDomainSchema.SchemaObjectClass,
        _server_type: str = "oid",
    ) -> None:
        """Fix objectClass kind mismatches with superior classes (server-specific)."""
        from flext_ldif._utilities._object_class import FlextLdifUtilitiesObjectClassFix

        part = FlextLdifUtilitiesObjectClassFix
        part.fix_kind_mismatch(schema_oc, _server_type)

    @staticmethod
    def fix_missing_sup(
        schema_oc: FlextLdifModelsDomainSchema.SchemaObjectClass,
    ) -> None:
        """Fix AUXILIARY ObjectClass missing SUP (superior) attribute."""
        from flext_ldif._utilities._object_class import FlextLdifUtilitiesObjectClassFix

        part = FlextLdifUtilitiesObjectClassFix
        part.fix_missing_sup(schema_oc)


class FlextLdifUtilitiesObjectClass(_FlextLdifUtilitiesObjectClassFix):
    """Facade for object_class utilities."""


__all__: list[str] = ["FlextLdifUtilitiesObjectClass"]
