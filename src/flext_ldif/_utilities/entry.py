# AUTO-GENERATED FILE — Regenerate with: make check
"""Extracted facade class from FlextLdifUtilities.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import (
        Callable,
        Mapping,
        MutableMapping,
        MutableSequence,
        Sequence,
    )

    from flext_ldif import p, t
    from flext_ldif._models import FlextLdifModelsSettings


class _FlextLdifUtilitiesEntryAccess:
    """Calls to ``FlextLdifUtilitiesEntryAccess``."""

    @staticmethod
    def has_attribute(entry: p.Ldif.Entry, attribute_name: str) -> bool:
        """Check if entry has a specific attribute (case-insensitive).

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryAccess

        part = FlextLdifUtilitiesEntryAccess
        return part.has_attribute(entry, attribute_name)

    @staticmethod
    def has_object_class(entry: p.Ldif.Entry, object_class: str) -> bool:
        """Check if entry has specified object class.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryAccess

        part = FlextLdifUtilitiesEntryAccess
        return part.has_object_class(entry, object_class)

    @staticmethod
    def matches_filter(
        entry: p.Ldif.Entry,
        filter_func: Callable[[p.Ldif.Entry], bool] | None = None,
    ) -> bool:
        """Check if entry matches a filter function.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryAccess

        part = FlextLdifUtilitiesEntryAccess
        return part.matches_filter(entry, filter_func)

    @staticmethod
    def resolve_attribute_values(
        entry: p.Ldif.Entry,
        attribute_name: str,
    ) -> MutableSequence[str]:
        """Get all values for a specific attribute (case-insensitive).

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryAccess

        part = FlextLdifUtilitiesEntryAccess
        return part.resolve_attribute_values(entry, attribute_name)

    @staticmethod
    def resolve_objectclass_names(entry: p.Ldif.Entry) -> MutableSequence[str]:
        """Get list of objectClass attribute values from entry.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryAccess

        part = FlextLdifUtilitiesEntryAccess
        return part.resolve_objectclass_names(entry)


class _FlextLdifUtilitiesEntryAnalysis:
    """Calls to ``FlextLdifUtilitiesEntryAnalysis``."""

    @staticmethod
    def analyze_differences(
        entry_attrs: t.Ldif.MetadataInputMapping,
        converted_attrs: MutableMapping[
            str,
            MutableSequence[t.Ldif.AttributeValue],
        ],
        original_dn: str,
        cleaned_dn: str,
        normalize_attr_fn: Callable[[str], str] | None = None,
    ) -> tuple[
        t.Ldif.MutableMetadataMapping,
        MutableMapping[str, t.Ldif.MutableMetadataMapping],
        t.Ldif.MutableMetadataMapping,
        t.MutableStrMapping,
    ]:
        """Analyze DN and attribute differences for round-trip support (DRY utility).

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryAnalysis

        part = FlextLdifUtilitiesEntryAnalysis
        return part.analyze_differences(
            entry_attrs, converted_attrs, original_dn, cleaned_dn, normalize_attr_fn
        )

    @staticmethod
    def analyze_minimal_differences(
        original: str,
        converted: str | None,
        context: str = "entry",
    ) -> t.Ldif.MutableMetadataMapping:
        """Analyze minimal differences between original and converted strings.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryAnalysis

        part = FlextLdifUtilitiesEntryAnalysis
        return part.analyze_minimal_differences(original, converted, context)

    @staticmethod
    def normalize_unconverted_attributes(
        value: t.JsonMapping | t.JsonValue | None,
    ) -> t.Ldif.UnconvertedAttributes:
        """Normalize metadata-carried unconverted attributes to the public LDIF shape.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryAnalysis

        part = FlextLdifUtilitiesEntryAnalysis
        return part.normalize_unconverted_attributes(value)


class _FlextLdifUtilitiesEntryAttrValidation:
    """Calls to ``FlextLdifUtilitiesEntryAttrValidation``."""

    @staticmethod
    def validate_attribute_descriptions(
        entry: p.Ldif.Entry,
    ) -> MutableSequence[str]:
        """Validate attribute descriptions per RFC 4512 section 2.5.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryAttrValidation

        part = FlextLdifUtilitiesEntryAttrValidation
        return part.validate_attribute_descriptions(entry)

    @staticmethod
    def validate_attribute_syntax(
        entry: p.Ldif.Entry,
    ) -> MutableSequence[str]:
        """Validate attribute name/option syntax per RFC 4512 section 2.5.1-2.5.2.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryAttrValidation

        part = FlextLdifUtilitiesEntryAttrValidation
        return part.validate_attribute_syntax(entry)

    @staticmethod
    def validate_binary_options(
        entry: p.Ldif.Entry,
    ) -> MutableSequence[str]:
        """Validate binary attribute options per RFC 2849 section 5.2.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryAttrValidation

        part = FlextLdifUtilitiesEntryAttrValidation
        return part.validate_binary_options(entry)


class _FlextLdifUtilitiesEntryBoolean:
    """Calls to ``FlextLdifUtilitiesEntryBoolean``."""

    @staticmethod
    def convert_boolean_attributes(
        attributes: Mapping[
            str,
            MutableSequence[str] | MutableSequence[bytes] | str | bytes,
        ],
        boolean_attr_names: set[str],
        *,
        source_format: str = "0/1",
        target_format: str = "TRUE/FALSE",
    ) -> t.MutableStrSequenceMapping:
        """Convert boolean attribute values between formats.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryBoolean

        part = FlextLdifUtilitiesEntryBoolean
        return part.convert_boolean_attributes(
            attributes,
            boolean_attr_names,
            source_format=source_format,
            target_format=target_format,
        )


class _FlextLdifUtilitiesEntryCriteria:
    """Calls to ``FlextLdifUtilitiesEntryCriteria``."""

    @staticmethod
    def matches_criteria(
        entry: p.Ldif.Entry,
        settings: FlextLdifModelsSettings.EntryCriteriaConfig | None = None,
        **kwargs: str | float | bool | None,
    ) -> bool:
        """Check multiple entry criteria in one call.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryCriteria

        part = FlextLdifUtilitiesEntryCriteria
        return part.matches_criteria(entry, settings, **kwargs)


class _FlextLdifUtilitiesEntryMatching:
    """Calls to ``FlextLdifUtilitiesEntryMatching``."""

    @staticmethod
    def detects_schema_entry(entry: p.Ldif.Entry, *, strict: bool = True) -> bool:
        """Check if entry is a REAL schema entry with schema definitions.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryMatching

        part = FlextLdifUtilitiesEntryMatching
        return part.detects_schema_entry(entry, strict=strict)

    @staticmethod
    def matches_entry_server_patterns(
        entry_dn: str,
        attributes: t.StrSequenceMapping,
        settings: p.Ldif.ServerPatternsConfig,
    ) -> bool:
        """Check if entry matches server-specific patterns.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryMatching

        part = FlextLdifUtilitiesEntryMatching
        return part.matches_entry_server_patterns(entry_dn, attributes, settings)


class _FlextLdifUtilitiesEntryOidRfc:
    """Calls to ``FlextLdifUtilitiesEntryOidRfc``."""

    @staticmethod
    def remap_oid_rfc_attributes(
        attributes: t.MutableStrSequenceMapping,
        *,
        attribute_mapping: Mapping[str, str],
        boolean_value_mapping: Mapping[str, str],
    ) -> t.MutableStrSequenceMapping:
        """Remap attribute names and boolean values for OID/RFC compatibility.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryOidRfc

        part = FlextLdifUtilitiesEntryOidRfc
        return part.remap_oid_rfc_attributes(
            attributes,
            attribute_mapping=attribute_mapping,
            boolean_value_mapping=boolean_value_mapping,
        )

    @staticmethod
    def transform_entry_attributes_between_oid_rfc(
        entry: p.Ldif.Entry,
        source_type_norm: str,
        target_type_norm: str,
    ) -> t.MutableStrSequenceMapping | None:
        """Compute transformed attribute map between OID and RFC formats.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryOidRfc

        part = FlextLdifUtilitiesEntryOidRfc
        return part.transform_entry_attributes_between_oid_rfc(
            entry, source_type_norm, target_type_norm
        )

    @staticmethod
    def transform_schema_dn_between_oid_rfc(
        entry: p.Ldif.Entry,
        source_type_norm: str,
        target_type_norm: str,
    ) -> str | None:
        """Compute transformed schema DN between OID and RFC conventions.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryOidRfc

        part = FlextLdifUtilitiesEntryOidRfc
        return part.transform_schema_dn_between_oid_rfc(
            entry, source_type_norm, target_type_norm
        )


class _FlextLdifUtilitiesEntryRfcViolations:
    """Calls to ``FlextLdifUtilitiesEntryRfcViolations``."""

    @staticmethod
    def collect_rfc_violations(entry: p.Ldif.Entry) -> tuple[str, MutableSequence[str]]:
        """Collect an entry's RFC 2849/4512/4514 violations without rejecting it.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryRfcViolations

        part = FlextLdifUtilitiesEntryRfcViolations
        return part.collect_rfc_violations(entry)

    @staticmethod
    def rfc_violation_context(
        entry: p.Ldif.Entry,
        dn_value: str,
        total_violations: int,
        previous: Mapping[str, str],
    ) -> t.MutableStrMapping:
        """Return the validation context recorded with an entry's RFC findings.

        The part documents the rest.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryRfcViolations

        part = FlextLdifUtilitiesEntryRfcViolations
        return part.rfc_violation_context(entry, dn_value, total_violations, previous)


class _FlextLdifUtilitiesEntryServerRules:
    """Calls to ``FlextLdifUtilitiesEntryServerRules``."""

    @staticmethod
    def check_binary_option_rule(
        entry: p.Ldif.Entry,
        rules: FlextLdifModelsSettings.ServerValidationRules,
    ) -> MutableSequence[str]:
        """Check binary attribute option requirement from server rules.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryServerRules

        part = FlextLdifUtilitiesEntryServerRules
        return part.check_binary_option_rule(entry, rules)

    @staticmethod
    def check_naming_attr_rule(
        entry: p.Ldif.Entry,
        rules: FlextLdifModelsSettings.ServerValidationRules,
        dn_value: str,
    ) -> MutableSequence[str]:
        """Check naming attribute requirement from server rules.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryServerRules

        part = FlextLdifUtilitiesEntryServerRules
        return part.check_naming_attr_rule(entry, rules, dn_value)

    @staticmethod
    def check_objectclass_rule(
        entry: p.Ldif.Entry,
        rules: FlextLdifModelsSettings.ServerValidationRules,
        dn_value: str,
    ) -> MutableSequence[str]:
        """Check objectClass requirement from server rules.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryServerRules

        part = FlextLdifUtilitiesEntryServerRules
        return part.check_objectclass_rule(entry, rules, dn_value)

    @staticmethod
    def parse_validation_rules(
        validation_rules: FlextLdifModelsSettings.ServerValidationRules
        | str
        | t.JsonMapping
        | None,
    ) -> FlextLdifModelsSettings.ServerValidationRules | None:
        """Normalize dynamic validation_rules payload to ServerValidationRules.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryServerRules

        part = FlextLdifUtilitiesEntryServerRules
        return part.parse_validation_rules(validation_rules)


class _FlextLdifUtilitiesEntryValidation:
    """Calls to ``FlextLdifUtilitiesEntryValidation``."""

    @staticmethod
    def dn_component_violations(dn_value: str) -> MutableSequence[str]:
        """Return one RFC 4514 § 2.3 violation per malformed RDN component.

        The part documents the rest.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryValidation

        part = FlextLdifUtilitiesEntryValidation
        return part.dn_component_violations(dn_value)

    @staticmethod
    def dn_components(dn_value: str) -> Sequence[str]:
        """Split a DN into its RDN components per RFC 4514 section 2.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryValidation

        part = FlextLdifUtilitiesEntryValidation
        return part.dn_components(dn_value)

    @staticmethod
    def naming_attribute(dn_value: str) -> str | None:
        """Return the lower-cased attribute naming the DN's first RDN.

        The part documents the rest.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryValidation

        part = FlextLdifUtilitiesEntryValidation
        return part.naming_attribute(dn_value)

    @staticmethod
    def validate_attributes_required(
        entry: p.Ldif.Entry,
    ) -> MutableSequence[str]:
        """Validate that entry has at least one attribute per RFC 2849 section 2.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryValidation

        part = FlextLdifUtilitiesEntryValidation
        return part.validate_attributes_required(entry)

    @staticmethod
    def validate_changetype(
        entry: p.Ldif.Entry,
    ) -> MutableSequence[str]:
        """Validate changetype field per RFC 2849 section 5.7.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryValidation

        part = FlextLdifUtilitiesEntryValidation
        return part.validate_changetype(entry)

    @staticmethod
    def validate_dn_format(dn_value: str) -> MutableSequence[str]:
        """Validate DN format per RFC 4514 section 2.3, 2.4.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryValidation

        part = FlextLdifUtilitiesEntryValidation
        return part.validate_dn_format(dn_value)

    @staticmethod
    def validate_naming_attribute(
        entry: p.Ldif.Entry,
        dn_value: str,
    ) -> MutableSequence[str]:
        """Validate naming attribute presence per RFC 4512 section 2.3.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryValidation

        part = FlextLdifUtilitiesEntryValidation
        return part.validate_naming_attribute(entry, dn_value)

    @staticmethod
    def validate_objectclass(
        entry: p.Ldif.Entry,
        dn_value: str,
    ) -> MutableSequence[str]:
        """Validate objectClass presence per RFC 4512 section 2.4.1.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._entry import FlextLdifUtilitiesEntryValidation

        part = FlextLdifUtilitiesEntryValidation
        return part.validate_objectclass(entry, dn_value)


class FlextLdifUtilitiesEntry(
    _FlextLdifUtilitiesEntryAccess,
    _FlextLdifUtilitiesEntryAnalysis,
    _FlextLdifUtilitiesEntryAttrValidation,
    _FlextLdifUtilitiesEntryBoolean,
    _FlextLdifUtilitiesEntryCriteria,
    _FlextLdifUtilitiesEntryMatching,
    _FlextLdifUtilitiesEntryOidRfc,
    _FlextLdifUtilitiesEntryRfcViolations,
    _FlextLdifUtilitiesEntryServerRules,
    _FlextLdifUtilitiesEntryValidation,
):
    """Facade for entry utilities."""


__all__: list[str] = ["FlextLdifUtilitiesEntry"]
