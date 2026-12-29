# AUTO-GENERATED FILE — Regenerate with: make check
"""Extracted facade class from FlextLdifUtilities.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from flext_ldif import p, t


class _FlextLdifUtilitiesValidationLdifValue:
    """Calls to ``FlextLdifUtilitiesValidationLdifValue``."""

    @staticmethod
    def validate_ldif_value(
        value: t.JsonValue,
        *validators: p.ValidatorSpec,
    ) -> p.Result[t.JsonValue]:
        from flext_ldif._utilities._validation import (
            FlextLdifUtilitiesValidationLdifValue,
        )

        part = FlextLdifUtilitiesValidationLdifValue
        return part.validate_ldif_value(value, *validators)


class _FlextLdifUtilitiesValidationRfc:
    """Calls to ``FlextLdifUtilitiesValidationRfc``."""

    @staticmethod
    def is_valid_rfc2849_attribute_value(value: str) -> bool:
        """Validate one RFC 2849 attribute value.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._validation import FlextLdifUtilitiesValidationRfc

        part = FlextLdifUtilitiesValidationRfc
        return part.is_valid_rfc2849_attribute_value(value)

    @staticmethod
    def is_valid_rfc4512_descriptor(value: str) -> bool:
        """Validate one RFC 4512 descriptor.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._validation import FlextLdifUtilitiesValidationRfc

        part = FlextLdifUtilitiesValidationRfc
        return part.is_valid_rfc4512_descriptor(value)

    @staticmethod
    def is_valid_rfc4514_dn_component(attribute_name: str, value: str) -> bool:
        """Validate one RFC 4514 DN component.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._validation import FlextLdifUtilitiesValidationRfc

        part = FlextLdifUtilitiesValidationRfc
        return part.is_valid_rfc4514_dn_component(attribute_name, value)


class FlextLdifUtilitiesValidation(
    _FlextLdifUtilitiesValidationLdifValue, _FlextLdifUtilitiesValidationRfc
):
    """Facade for validation utilities."""


__all__: list[str] = ["FlextLdifUtilitiesValidation"]
