"""LDIF entry OID/RFC transformation utilities.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import MutableSequence
from typing import TYPE_CHECKING

import flext_ldif
from flext_ldif import t

if TYPE_CHECKING:
    from collections.abc import Mapping

    from flext_ldif import p


class FlextLdifUtilitiesEntryOidRfc:
    """Transform entry attributes and schema DNs between OID and RFC forms."""

    @staticmethod
    def remap_oid_rfc_attributes(
        attributes: t.MutableStrSequenceMapping,
        *,
        attribute_mapping: Mapping[str, str],
        boolean_value_mapping: Mapping[str, str],
    ) -> t.MutableStrSequenceMapping:
        """Remap attribute names and boolean values for OID/RFC compatibility.

        Returns:
            The resulting ``t.MutableStrSequenceMapping``.

        """
        remapped: t.MutableStrSequenceMapping = {}
        for attr_name, values in attributes.items():
            normalized_name = attr_name.lower()
            normalized_values: MutableSequence[str] = list(values)
            converted_values = (
                [boolean_value_mapping.get(value, value) for value in normalized_values]
                if normalized_name in flext_ldif.c.Ldif.OID_BOOLEAN_ATTRIBUTES
                else normalized_values
            )
            mapped_name = attribute_mapping.get(normalized_name, normalized_name)
            remapped[mapped_name] = converted_values
        return remapped

    @staticmethod
    def transform_entry_attributes_between_oid_rfc(
        entry: p.Ldif.Entry,
        source_type_norm: str,
        target_type_norm: str,
    ) -> t.MutableStrSequenceMapping | None:
        """Compute transformed attribute map between OID and RFC formats.

        Returns:
            The resulting ``t.MutableStrSequenceMapping | None``.

        """
        attributes_model = entry.attributes
        if attributes_model is None or not attributes_model.attributes:
            return None
        current_attrs = dict(attributes_model.attributes)
        transformed_attrs: t.MutableStrSequenceMapping | None = None
        if source_type_norm == "oid" and target_type_norm == "rfc":
            transformed_attrs = FlextLdifUtilitiesEntryOidRfc.remap_oid_rfc_attributes(
                current_attrs,
                attribute_mapping=flext_ldif.c.Ldif.ATTRIBUTE_TRANSFORMATION_OID_TO_RFC,
                boolean_value_mapping=flext_ldif.c.Ldif.OID_TO_RFC_BOOL,
            )
        elif source_type_norm == "rfc" and target_type_norm == "oid":
            transformed_attrs = FlextLdifUtilitiesEntryOidRfc.remap_oid_rfc_attributes(
                current_attrs,
                attribute_mapping=flext_ldif.c.Ldif.ATTRIBUTE_TRANSFORMATION_RFC_TO_OID,
                boolean_value_mapping=flext_ldif.c.Ldif.RFC_TO_OID_BOOL,
            )
        return transformed_attrs

    @staticmethod
    def transform_schema_dn_between_oid_rfc(
        entry: p.Ldif.Entry,
        source_type_norm: str,
        target_type_norm: str,
    ) -> str | None:
        """Compute transformed schema DN between OID and RFC conventions.

        Returns:
            The resulting ``str | None``.

        """
        dn_model = entry.dn
        if dn_model is None:
            return None
        dn_value: str = dn_model.value
        is_oid_to_rfc = (
            source_type_norm == flext_ldif.c.Ldif.ServerTypes.OID
            and target_type_norm == flext_ldif.c.Ldif.ServerTypes.RFC
        )
        is_rfc_to_oid = (
            source_type_norm == flext_ldif.c.Ldif.ServerTypes.RFC
            and target_type_norm == flext_ldif.c.Ldif.ServerTypes.OID
        )
        if is_oid_to_rfc:
            source_dn, target_dn = (
                flext_ldif.c.Ldif.OID_SCHEMA_DN,
                flext_ldif.c.Ldif.RFC_SCHEMA_DN,
            )
        elif is_rfc_to_oid:
            source_dn, target_dn = (
                flext_ldif.c.Ldif.RFC_SCHEMA_DN,
                flext_ldif.c.Ldif.OID_SCHEMA_DN,
            )
        else:
            return None
        if source_dn not in dn_value.lower():
            return None
        return dn_value.replace(source_dn, target_dn)


__all__: list[str] = ["FlextLdifUtilitiesEntryOidRfc"]
