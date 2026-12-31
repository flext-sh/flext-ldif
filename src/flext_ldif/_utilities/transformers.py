# AUTO-GENERATED FILE — Regenerate with: make check
"""Extracted facade class from FlextLdifUtilities.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_ldif import c

if TYPE_CHECKING:
    from flext_ldif import p, t


class _FlextLdifUtilitiesTransformersAttrs:
    """Calls to ``FlextLdifUtilitiesTransformersAttrs``."""

    @staticmethod
    def entry_with_attributes(
        entry: p.Ldif.Entry,
        attributes: t.MutableStrSequenceMapping,
    ) -> p.Ldif.Entry:
        """Replace an entry's attribute values, keeping its attribute metadata.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._transformers import (
            FlextLdifUtilitiesTransformersAttrs,
        )

        part = FlextLdifUtilitiesTransformersAttrs
        return part.entry_with_attributes(entry, attributes)

    @staticmethod
    def normalize_entry_attrs(
        item: p.Ldif.Entry,
        *,
        case_fold_names: bool = True,
        trim_values: bool = True,
        remove_empty: bool = False,
    ) -> p.Result[p.Ldif.Entry]:
        """Normalize attribute names and values of one entry.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._transformers import (
            FlextLdifUtilitiesTransformersAttrs,
        )

        part = FlextLdifUtilitiesTransformersAttrs
        return part.normalize_entry_attrs(
            item,
            case_fold_names=case_fold_names,
            trim_values=trim_values,
            remove_empty=remove_empty,
        )


class _FlextLdifUtilitiesTransformersDn:
    """Calls to ``FlextLdifUtilitiesTransformersDn``."""

    @staticmethod
    def normalize_entry_dn(
        item: p.Ldif.Entry,
        *,
        case: c.Ldif.CaseFoldOption = c.Ldif.CaseFoldOption.LOWER,
        spaces: c.Ldif.SpaceHandlingOption = c.Ldif.SpaceHandlingOption.TRIM,
        validate: bool = True,
    ) -> p.Result[p.Ldif.Entry]:
        """Normalize the DN of one entry (validation, case folding, spaces).

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._transformers import FlextLdifUtilitiesTransformersDn

        part = FlextLdifUtilitiesTransformersDn
        return part.normalize_entry_dn(
            item, case=case, spaces=spaces, validate=validate
        )

    @staticmethod
    def validate_dn_components(dn_str: str) -> p.Result[bool]:
        """Validate DN components.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._transformers import FlextLdifUtilitiesTransformersDn

        part = FlextLdifUtilitiesTransformersDn
        return part.validate_dn_components(dn_str)


class FlextLdifUtilitiesTransformers(
    _FlextLdifUtilitiesTransformersAttrs, _FlextLdifUtilitiesTransformersDn
):
    """Facade for transformers utilities."""


__all__: list[str] = ["FlextLdifUtilitiesTransformers"]
