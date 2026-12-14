"""Analysis Service - Entry Analysis and Validation.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import MutableSequence
from typing import TYPE_CHECKING

import flext_ldif
from flext_ldif import p, s, services

if TYPE_CHECKING:
    from collections.abc import Sequence


class FlextLdifAnalysis(s[p.Ldif.Response]):
    """Service for entry analysis and validation."""

    @staticmethod
    def _validate_entry_attributes(
        entry: p.Ldif.Entry,
        dn_str: str,
        validation_service: p.Ldif.ValidationService,
    ) -> tuple[bool, MutableSequence[str]]:
        """Validate entry attributes.

        Returns:
            The resulting ``tuple[bool, MutableSequence[str]]``.

        """
        errors: MutableSequence[str] = []
        valid = True
        if entry.attributes is None:
            errors.append(f"Entry {dn_str}: Attributes cannot be None")
            return (False, errors)
        for attr_name in entry.attributes.attributes:
            attr_result = validation_service.validate_attribute_name(attr_name)
            if attr_result.failure or not attr_result.value:
                errors.append(f"Entry {dn_str}: Invalid attribute name '{attr_name}'")
                valid = False
        return (valid, errors)

    @staticmethod
    def _validate_entry_dn(
        entry: p.Ldif.Entry,
    ) -> tuple[bool, str, MutableSequence[str]]:
        """Validate entry DN.

        Returns:
            The resulting ``tuple[bool, str, MutableSequence[str]]``.

        """
        errors: MutableSequence[str] = []
        if entry.dn is None:
            errors.append("Entry has None DN")
            return (False, "", errors)
        dn_str = str(entry.dn)
        if not dn_str:
            errors.append(f"Entry has invalid DN: {entry.dn}")
            return (False, dn_str, errors)
        return (True, dn_str, errors)

    @staticmethod
    def _validate_entry_objectclasses(
        entry: p.Ldif.Entry,
        dn_str: str,
        validation_service: p.Ldif.ValidationService,
    ) -> tuple[bool, MutableSequence[str]]:
        """Validate entry objectClass values.

        Returns:
            The resulting ``tuple[bool, MutableSequence[str]]``.

        """
        errors: MutableSequence[str] = []
        valid = True
        oc_values: MutableSequence[str] = flext_ldif.u.Ldif.resolve_objectclass_names(
            entry
        )
        for oc_item in oc_values:
            oc_result = validation_service.validate_objectclass_name(oc_item)
            if oc_result.failure or not oc_result.value:
                errors.append(f"Entry {dn_str}: Invalid objectClass '{oc_item}'")
                valid = False
        return (valid, errors)

    @staticmethod
    def _validate_single_entry(
        entry: p.Ldif.Entry,
        validation_service: p.Ldif.ValidationService,
    ) -> tuple[bool, MutableSequence[str]]:
        """Validate a single LDIF entry.

        Returns:
            The resulting ``tuple[bool, MutableSequence[str]]``.

        """
        errors: MutableSequence[str] = []
        is_entry_valid = True
        dn_valid, dn_str, dn_errors = FlextLdifAnalysis._validate_entry_dn(entry)
        errors.extend(dn_errors)
        if not dn_valid:
            return (False, errors)
        is_entry_valid = is_entry_valid and dn_valid
        attrs_valid, attrs_errors = FlextLdifAnalysis._validate_entry_attributes(
            entry,
            dn_str,
            validation_service,
        )
        errors.extend(attrs_errors)
        if not attrs_valid:
            return (False, errors)
        is_entry_valid = is_entry_valid and attrs_valid
        oc_valid, oc_errors = FlextLdifAnalysis._validate_entry_objectclasses(
            entry,
            dn_str,
            validation_service,
        )
        errors.extend(oc_errors)
        is_entry_valid = is_entry_valid and oc_valid
        return (is_entry_valid, errors)

    def validate_entries(
        self,
        entries: Sequence[p.Ldif.Entry] | p.Ldif.ParseResponse,
        validation_service: p.Ldif.ValidationService | None = None,
    ) -> p.Result[p.Ldif.ValidationResult]:
        """Validate LDIF entries against RFC 2849/4512 standards.

        Without an explicit ``validation_service``, a composition that is
        itself a validation service (the facade) validates with itself;
        otherwise a fresh ``FlextLdifValidation`` is used.

        Returns:
            The resulting ``p.Result[p.Ldif.ValidationResult]``.

        """
        # Why: mro-4p0t — accept ParseResponse like statistics/categorization services.

        normalized_entries = flext_ldif.u.Ldif.as_entries(entries)
        errors: MutableSequence[str] = []
        valid_count = 0
        svc: p.Ldif.ValidationService
        if validation_service is not None:
            svc = validation_service
        elif isinstance(self, p.Ldif.ValidationService):
            svc = self
        else:
            svc = services.FlextLdifValidation()

        def validate_entry(entry: p.Ldif.Entry) -> bool:
            """Validate single entry and collect errors.

            Returns:
                The resulting ``bool``.

            """
            is_entry_valid, entry_errors = FlextLdifAnalysis._validate_single_entry(
                entry,
                svc,
            )
            errors.extend(entry_errors)
            return is_entry_valid

        validation_results = flext_ldif.u.map(normalized_entries, validate_entry)
        valid_results = [r for r in validation_results if r is True]
        valid_count = flext_ldif.u.count(valid_results)
        total_entries = flext_ldif.u.count(normalized_entries)
        invalid_count = total_entries - valid_count
        return flext_ldif.r[p.Ldif.ValidationResult].ok(
            flext_ldif.m.Ldif.ValidationResult.model_validate({
                "valid": invalid_count == 0,
                "total_entries": total_entries,
                "valid_entries": valid_count,
                "invalid_entries": invalid_count,
                "errors": errors[:100],
            }),
        )


__all__: list[str] = ["FlextLdifAnalysis"]
