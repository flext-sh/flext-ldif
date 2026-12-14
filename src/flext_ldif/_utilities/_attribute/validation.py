"""Attribute validation for RFC 4512 § 2.5 compliance.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import flext_ldif


class FlextLdifUtilitiesAttributeValidation:
    """Attribute validation operations."""

    @staticmethod
    def validate_attribute_name(attribute_name: str) -> bool:
        """Validate base attribute name against RFC 4512 § 2.5.

        Returns:
            The resulting ``bool``.

        """
        if not attribute_name:
            return False
        if len(attribute_name) > flext_ldif.c.Ldif.MAX_ATTRIBUTE_NAME_LENGTH:
            return False
        return flext_ldif.c.Ldif.ATTRIBUTE_NAME_RE.match(attribute_name) is not None


__all__: list[str] = ["FlextLdifUtilitiesAttributeValidation"]
