# AUTO-GENERATED FILE — Regenerate with: make check
"""Extracted facade class from FlextLdifUtilities.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_ldif import c

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, MutableSequence

    from flext_ldif import FlextLdifModels, p, t


class _FlextLdifUtilitiesSchemaBuild:
    """Calls to ``FlextLdifUtilitiesSchemaBuild``."""

    @staticmethod
    def build_attribute_parts_with_metadata(
        attr_data: p.Ldif.SchemaAttribute,
        *,
        restore_original: bool = True,
    ) -> MutableSequence[str]:
        """Build RFC 4512 attribute parts with full metadata restoration.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaBuild

        part = FlextLdifUtilitiesSchemaBuild
        return part.build_attribute_parts_with_metadata(
            attr_data, restore_original=restore_original
        )

    @staticmethod
    def build_objectclass_parts_with_metadata(
        oc_data: p.Ldif.SchemaObjectClass,
        *,
        restore_original: bool = True,
    ) -> MutableSequence[str]:
        """Build RFC 4512 objectClass parts with full metadata restoration.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaBuild

        part = FlextLdifUtilitiesSchemaBuild
        return part.build_objectclass_parts_with_metadata(
            oc_data, restore_original=restore_original
        )

    @staticmethod
    def should_restore_schema_original_format(
        metadata: p.Ldif.ServerMetadata | None,
        target_server_type: str | None,
    ) -> bool:
        """Restore original schema text only for same-server round-trips.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaBuild

        part = FlextLdifUtilitiesSchemaBuild
        return part.should_restore_schema_original_format(metadata, target_server_type)

    @staticmethod
    def validate_syntax_oid(syntax: str | None) -> str | None:
        """Validate syntax OID format.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaBuild

        part = FlextLdifUtilitiesSchemaBuild
        return part.validate_syntax_oid(syntax)

    @staticmethod
    def write_attribute(attr_data: p.Ldif.SchemaAttribute) -> str:
        """Write RFC 4512 attribute definition string from SchemaAttribute protocol.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaBuild

        part = FlextLdifUtilitiesSchemaBuild
        return part.write_attribute(attr_data)

    @staticmethod
    def write_objectclass(oc_data: p.Ldif.SchemaObjectClass) -> str:
        """Write RFC 4512 objectClass definition string from SchemaObjectClass protocol.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaBuild

        part = FlextLdifUtilitiesSchemaBuild
        return part.write_objectclass(oc_data)


class _FlextLdifUtilitiesSchemaExtract:
    """Calls to ``FlextLdifUtilitiesSchemaExtract``."""

    @staticmethod
    def extract_attribute_flags(attr_definition: str) -> tuple[bool, bool]:
        """Extract boolean flags (single_value, no_user_modification) from attribute.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaExtract

        part = FlextLdifUtilitiesSchemaExtract
        return part.extract_attribute_flags(attr_definition)

    @staticmethod
    def extract_attribute_matching_rules(
        attr_definition: str,
    ) -> tuple[str | None, str | None, str | None]:
        """Extract matching rules (equality, substr, ordering) from attribute.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaExtract

        part = FlextLdifUtilitiesSchemaExtract
        return part.extract_attribute_matching_rules(attr_definition)

    @staticmethod
    def extract_attribute_sup_usage(
        attr_definition: str,
    ) -> tuple[str | None, str | None]:
        """Extract SUP and USAGE from attribute definition.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaExtract

        part = FlextLdifUtilitiesSchemaExtract
        return part.extract_attribute_sup_usage(attr_definition)

    @staticmethod
    def extract_attribute_syntax(attr_definition: str) -> tuple[str | None, int | None]:
        """Extract SYNTAX and length from attribute definition.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaExtract

        part = FlextLdifUtilitiesSchemaExtract
        return part.extract_attribute_syntax(attr_definition)

    @staticmethod
    def extract_objectclass_kind(oc_definition: str) -> str:
        """Extract KIND from objectClass definition.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaExtract

        part = FlextLdifUtilitiesSchemaExtract
        return part.extract_objectclass_kind(oc_definition)

    @staticmethod
    def extract_objectclass_must_may(
        oc_definition: str,
        *,
        must_separator: str = c.Ldif.SCHEMA_VALUE_SEPARATOR,
        may_separator: str = c.Ldif.SCHEMA_VALUE_SEPARATOR,
    ) -> tuple[MutableSequence[str] | None, MutableSequence[str] | None]:
        """Extract MUST and MAY attributes from objectClass definition.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaExtract

        part = FlextLdifUtilitiesSchemaExtract
        return part.extract_objectclass_must_may(
            oc_definition, must_separator=must_separator, may_separator=may_separator
        )

    @staticmethod
    def extract_objectclass_sup(oc_definition: str) -> str | None:
        """Extract SUP from objectClass definition.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaExtract

        part = FlextLdifUtilitiesSchemaExtract
        return part.extract_objectclass_sup(oc_definition)

    @staticmethod
    def extract_schema_basic_fields(
        definition: str,
        definition_label: str,
    ) -> p.Result[tuple[str, str, str | None]]:
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaExtract

        part = FlextLdifUtilitiesSchemaExtract
        return part.extract_schema_basic_fields(definition, definition_label)

    @staticmethod
    def extract_schema_items_from_lines[
        SchemaModelT: FlextLdifModels.Ldif.SchemaElement,
    ](
        ldif_content: str,
        parse_callback: Callable[[str], p.Result[SchemaModelT]],
        line_prefix: str,
        model_type: type[SchemaModelT],
    ) -> MutableSequence[SchemaModelT]:
        """Extract schema items from LDIF content lines.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaExtract

        part = FlextLdifUtilitiesSchemaExtract
        return part.extract_schema_items_from_lines(
            ldif_content, parse_callback, line_prefix, model_type
        )

    @staticmethod
    def schema_definition_identifiers(definition: str) -> frozenset[str]:
        """Return the RFC OID and case-insensitive NAME aliases."""
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaExtract

        part = FlextLdifUtilitiesSchemaExtract
        return part.schema_definition_identifiers(definition)

    @staticmethod
    def split_schema_values(
        value: str,
        *,
        separator: str = c.Ldif.SCHEMA_VALUE_SEPARATOR,
    ) -> MutableSequence[str]:
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaExtract

        part = FlextLdifUtilitiesSchemaExtract
        return part.split_schema_values(value, separator=separator)


class _FlextLdifUtilitiesSchemaFormat:
    """Calls to ``FlextLdifUtilitiesSchemaFormat``."""

    @staticmethod
    def apply_trailing_spaces(
        attr_data: p.Ldif.SchemaAttribute | p.Ldif.SchemaObjectClass,
        parts: MutableSequence[str],
    ) -> None:
        """Apply trailing spaces from metadata if available."""
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaFormat

        part = FlextLdifUtilitiesSchemaFormat
        part.apply_trailing_spaces(attr_data, parts)

    @staticmethod
    def build_name_part(
        attr_data: p.Ldif.SchemaAttribute | p.Ldif.SchemaObjectClass,
        *,
        restore_format: bool = False,
    ) -> str | None:
        """Build NAME part with optional format restoration.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaFormat

        part = FlextLdifUtilitiesSchemaFormat
        return part.build_name_part(attr_data, restore_format=restore_format)

    @staticmethod
    def build_obsolete_part(
        attr_data: p.Ldif.SchemaAttribute | p.Ldif.SchemaObjectClass,
        parts: MutableSequence[str],
        field_order: MutableSequence[str] | None,
        *,
        restore_position: bool = False,
    ) -> None:
        """Build OBSOLETE part with optional position restoration."""
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaFormat

        part = FlextLdifUtilitiesSchemaFormat
        part.build_obsolete_part(
            attr_data, parts, field_order, restore_position=restore_position
        )

    @staticmethod
    def build_x_origin_part(
        attr_data: p.Ldif.SchemaAttribute | p.Ldif.SchemaObjectClass,
        *,
        restore_format: bool = False,
    ) -> str | None:
        """Build X-ORIGIN part with optional format restoration.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaFormat

        part = FlextLdifUtilitiesSchemaFormat
        return part.build_x_origin_part(attr_data, restore_format=restore_format)

    @staticmethod
    def format_attribute_list(
        attr_list: str | MutableSequence[str] | None,
        prefix: str,
    ) -> str | None:
        """Format attribute list (MUST/MAY) for objectClass definition.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaFormat

        part = FlextLdifUtilitiesSchemaFormat
        return part.format_attribute_list(attr_list, prefix)

    @staticmethod
    def format_sup_list(sup_value: str | MutableSequence[str] | None) -> str | None:
        """Format SUP (superior) list for objectClass definition.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaFormat

        part = FlextLdifUtilitiesSchemaFormat
        return part.format_sup_list(sup_value)

    @staticmethod
    def resolve_field_order(
        attr_data: p.Ldif.SchemaAttribute | p.Ldif.SchemaObjectClass,
    ) -> MutableSequence[str] | None:
        """Extract field order from metadata if available.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaFormat

        part = FlextLdifUtilitiesSchemaFormat
        return part.resolve_field_order(attr_data)

    @staticmethod
    def try_restore_objectclass_original_format(
        oc_data: p.Ldif.SchemaObjectClass,
        *,
        restore_original: bool = True,
    ) -> MutableSequence[str] | None:
        """Try to restore original format from metadata for objectClass.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaFormat

        part = FlextLdifUtilitiesSchemaFormat
        return part.try_restore_objectclass_original_format(
            oc_data, restore_original=restore_original
        )

    @staticmethod
    def try_restore_original_format(
        attr_data: p.Ldif.SchemaAttribute,
    ) -> MutableSequence[str] | None:
        """Try to restore original format from metadata for perfect round-trip.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaFormat

        part = FlextLdifUtilitiesSchemaFormat
        return part.try_restore_original_format(attr_data)


class _FlextLdifUtilitiesSchemaNormalize:
    """Calls to ``FlextLdifUtilitiesSchemaNormalize``."""

    @staticmethod
    def boolean_attribute(
        attribute_name: str | None,
        boolean_attributes: set[str],
    ) -> bool:
        """Check if attribute is in boolean attributes set (case-insensitive).

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaNormalize

        part = FlextLdifUtilitiesSchemaNormalize
        return part.boolean_attribute(attribute_name, boolean_attributes)

    @staticmethod
    def build_available_attributes_set(
        attributes: MutableSequence[p.Ldif.SchemaAttribute],
    ) -> set[str]:
        """Build set of available attribute names (lowercase) for dependency validation.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaNormalize

        part = FlextLdifUtilitiesSchemaNormalize
        return part.build_available_attributes_set(attributes)

    @staticmethod
    def normalize_attribute_name(
        attribute_name: str | None,
        *,
        case_sensitive: bool = False,
    ) -> str | None:
        """Normalize attribute name for case-insensitive comparisons.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaNormalize

        part = FlextLdifUtilitiesSchemaNormalize
        return part.normalize_attribute_name(
            attribute_name, case_sensitive=case_sensitive
        )

    @staticmethod
    def normalize_matching_rules(
        equality: str | None,
        substr: str | None = None,
        **kwargs: Mapping[str, str] | None,
    ) -> tuple[str | None, str | None]:
        """Normalize EQUALITY and SUBSTR matching rules.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaNormalize

        part = FlextLdifUtilitiesSchemaNormalize
        return part.normalize_matching_rules(equality, substr, **kwargs)

    @staticmethod
    def normalize_name(
        name_value: str | None,
        suffixes_to_remove: MutableSequence[str] | None = None,
        char_replacements: t.MutableStrMapping | None = None,
    ) -> str | None:
        """Normalize attribute NAME field.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaNormalize

        part = FlextLdifUtilitiesSchemaNormalize
        return part.normalize_name(name_value, suffixes_to_remove, char_replacements)

    @staticmethod
    def normalize_syntax_oid(
        syntax: str | None,
        *,
        replacements: Mapping[str, str] | None = None,
    ) -> str | None:
        """Normalize SYNTAX OID field.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaNormalize

        part = FlextLdifUtilitiesSchemaNormalize
        return part.normalize_syntax_oid(syntax, replacements=replacements)

    @staticmethod
    def replace_invalid_substr_rule(
        substr: str | None,
        invalid_rules: t.OptionalStrMapping,
    ) -> str | None:
        """Replace invalid SUBSTR rule with valid replacement.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaNormalize

        part = FlextLdifUtilitiesSchemaNormalize
        return part.replace_invalid_substr_rule(substr, invalid_rules)

    @staticmethod
    def schema_definition_semantics(
        attribute: str, definition: str
    ) -> t.Ldif.MutableMetadataMapping:
        """Compare parsed RFC content, excluding storage/provenance annotations.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaNormalize

        part = FlextLdifUtilitiesSchemaNormalize
        return part.schema_definition_semantics(attribute, definition)


class _FlextLdifUtilitiesSchemaParse:
    """Calls to ``FlextLdifUtilitiesSchemaParse``."""

    @staticmethod
    def build_metadata(
        definition: str,
        additional_extensions: t.Ldif.MutableMetadataMapping | None = None,
    ) -> t.Ldif.MutableMetadataMapping:
        """Build metadata extensions dictionary for schema definitions.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaParse

        part = FlextLdifUtilitiesSchemaParse
        return part.build_metadata(definition, additional_extensions)

    @staticmethod
    def detect_schema_type(
        definition: str | p.Ldif.SchemaAttribute | p.Ldif.SchemaObjectClass,
    ) -> c.Ldif.SchemaItemKind:
        """Detect schema type (attribute or objectclass) for automatic routing.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaParse

        part = FlextLdifUtilitiesSchemaParse
        return part.detect_schema_type(definition)

    @staticmethod
    def extract_attributes_from_lines(
        ldif_content: str,
        parse_callback: Callable[[str], p.Result[p.Ldif.SchemaAttribute]],
    ) -> MutableSequence[p.Ldif.SchemaAttribute]:
        """Extract and parse all attributeTypes from LDIF content lines.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaParse

        part = FlextLdifUtilitiesSchemaParse
        return part.extract_attributes_from_lines(ldif_content, parse_callback)

    @staticmethod
    def extract_objectclasses_from_lines(
        ldif_content: str,
        parse_callback: Callable[
            [str],
            p.Result[p.Ldif.SchemaObjectClass],
        ],
    ) -> MutableSequence[p.Ldif.SchemaObjectClass]:
        """Extract and parse all objectClasses from LDIF content lines.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaParse

        part = FlextLdifUtilitiesSchemaParse
        return part.extract_objectclasses_from_lines(ldif_content, parse_callback)

    @staticmethod
    def parse_attribute(
        attr_definition: str,
        *,
        validate_syntax: bool = True,
    ) -> p.Result[t.Ldif.MutableMetadataMapping]:
        """Parse RFC 4512 attribute definition into structured data.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaParse

        part = FlextLdifUtilitiesSchemaParse
        return part.parse_attribute(attr_definition, validate_syntax=validate_syntax)

    @staticmethod
    def parse_objectclass(oc_definition: str) -> t.Ldif.MutableMetadataMapping:
        """Parse RFC 4512 objectClass definition into structured data.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._schema import FlextLdifUtilitiesSchemaParse

        part = FlextLdifUtilitiesSchemaParse
        return part.parse_objectclass(oc_definition)


class FlextLdifUtilitiesSchema(
    _FlextLdifUtilitiesSchemaBuild,
    _FlextLdifUtilitiesSchemaExtract,
    _FlextLdifUtilitiesSchemaFormat,
    _FlextLdifUtilitiesSchemaNormalize,
    _FlextLdifUtilitiesSchemaParse,
):
    """Facade for schema utilities."""


__all__: list[str] = ["FlextLdifUtilitiesSchema"]
