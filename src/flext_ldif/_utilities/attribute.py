# AUTO-GENERATED FILE — Regenerate with: make check
"""Extracted facade class from FlextLdifUtilities.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations


class _FlextLdifUtilitiesAttributeValidation:
    """Calls to ``FlextLdifUtilitiesAttributeValidation``."""

    @staticmethod
    def validate_attribute_name(attribute_name: str) -> bool:
        """Validate base attribute name against RFC 4512 § 2.5.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._attribute import (
            FlextLdifUtilitiesAttributeValidation,
        )

        part = FlextLdifUtilitiesAttributeValidation
        return part.validate_attribute_name(attribute_name)


class FlextLdifUtilitiesAttribute(_FlextLdifUtilitiesAttributeValidation):
    """Facade for attribute utilities."""


__all__: list[str] = ["FlextLdifUtilitiesAttribute"]
