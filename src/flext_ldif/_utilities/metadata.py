# AUTO-GENERATED FILE — Regenerate with: make check
"""Extracted facade class from FlextLdifUtilities.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import MutableMapping, MutableSequence

    from flext_ldif import FlextLdifModels, c, m, p, t


class _FlextLdifUtilitiesMetadataBuilders:
    """Calls to ``FlextLdifUtilitiesMetadataBuilders``."""

    @staticmethod
    def build_acl_metadata_complete(
        server_type: str,
        _original_acl_format: str | None = None,
        **extra: t.Ldif.Scalar,
    ) -> t.MutableConfigurationMapping:
        """Build metadata for ACL parsing as a dictionary.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._metadata import FlextLdifUtilitiesMetadataBuilders

        part = FlextLdifUtilitiesMetadataBuilders
        return part.build_acl_metadata_complete(
            server_type, _original_acl_format, **extra
        )

    @staticmethod
    def build_entry_metadata_extensions(
        server_type: str,
    ) -> t.Ldif.MutableMetadataMapping:
        """Build metadata extensions for entry as a dictionary.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._metadata import FlextLdifUtilitiesMetadataBuilders

        part = FlextLdifUtilitiesMetadataBuilders
        return part.build_entry_metadata_extensions(server_type)

    @staticmethod
    def build_entry_parse_metadata(
        settings: p.Ldif.EntryParseMetadataConfig,
    ) -> p.Ldif.ServerMetadata:
        """Build ServerMetadata for entry parsing with format preservation.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._metadata import FlextLdifUtilitiesMetadataBuilders

        part = FlextLdifUtilitiesMetadataBuilders
        return part.build_entry_parse_metadata(settings)

    @staticmethod
    def build_original_format_details(
        server_type: str,
        **extra: t.Ldif.Scalar,
    ) -> p.Ldif.FormatDetails:
        """Build original format details for round-trip preservation.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._metadata import FlextLdifUtilitiesMetadataBuilders

        part = FlextLdifUtilitiesMetadataBuilders
        return part.build_original_format_details(server_type, **extra)

    @staticmethod
    def build_rfc_compliance_metadata(
        server_type: str,
        **extra: t.Ldif.Scalar,
    ) -> MutableMapping[
        str,
        str | bool | MutableSequence[str] | t.MutableAttributeMapping,
    ]:
        """Build RFC compliance metadata as a dictionary.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._metadata import FlextLdifUtilitiesMetadataBuilders

        part = FlextLdifUtilitiesMetadataBuilders
        return part.build_rfc_compliance_metadata(server_type, **extra)

    @staticmethod
    def server_metadata_for(
        server_type: str | c.Ldif.ServerTypes | None = None,
        extensions: t.MutableJsonMapping | t.Ldif.MetadataInputMapping | None = None,
    ) -> FlextLdifModels.Ldif.ServerMetadata:
        """Create ServerMetadata with extensions validated at the model boundary.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._metadata import FlextLdifUtilitiesMetadataBuilders

        part = FlextLdifUtilitiesMetadataBuilders
        return part.server_metadata_for(server_type, extensions)


class _FlextLdifUtilitiesMetadataEntryStats:
    """Calls to ``FlextLdifUtilitiesMetadataEntryStats``."""

    @staticmethod
    def update_entry_statistics(
        entry: p.Ldif.Entry,
        *,
        category: str | None = None,
        mark_rejected: tuple[str, str] | None = None,
        mark_filtered: tuple[str, bool] | None = None,
    ) -> p.Ldif.Entry:
        """Apply immutable statistics updates without revalidating owned models.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._metadata import FlextLdifUtilitiesMetadataEntryStats

        part = FlextLdifUtilitiesMetadataEntryStats
        return part.update_entry_statistics(
            entry,
            category=category,
            mark_rejected=mark_rejected,
            mark_filtered=mark_filtered,
        )


class _FlextLdifUtilitiesMetadataJsonCore:
    """Calls to ``FlextLdifUtilitiesMetadataJsonCore``."""

    @staticmethod
    def dump_dynamic_metadata(value: t.Ldif.MetadataInputMapping | None) -> str:
        """Serialize metadata-shaped mappings to a canonical JSON string.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._metadata import FlextLdifUtilitiesMetadataJsonCore

        part = FlextLdifUtilitiesMetadataJsonCore
        return part.dump_dynamic_metadata(value)

    @staticmethod
    def dump_json_payload(value: t.JsonPayload | None) -> str:
        """Serialize any CLI JSON-compatible payload through the canonical DSL.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._metadata import FlextLdifUtilitiesMetadataJsonCore

        part = FlextLdifUtilitiesMetadataJsonCore
        return part.dump_json_payload(value)


class _FlextLdifUtilitiesMetadataMatch:
    """Calls to ``FlextLdifUtilitiesMetadataMatch``."""

    @staticmethod
    def extract_leading_trailing_spaces(definition: str) -> t.MutableStrMapping:
        """Extract leading and trailing spaces.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._metadata import FlextLdifUtilitiesMetadataMatch

        part = FlextLdifUtilitiesMetadataMatch
        return part.extract_leading_trailing_spaces(definition)

    @staticmethod
    def extract_matching_rule_details(definition: str) -> t.MutableFeatureFlagMapping:
        """Extract EQUALITY/SUBSTR/ORDERING details.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._metadata import FlextLdifUtilitiesMetadataMatch

        part = FlextLdifUtilitiesMetadataMatch
        return part.extract_matching_rule_details(definition)

    @staticmethod
    def extract_single_value_details(definition: str) -> t.MutableFeatureFlagMapping:
        """Extract SINGLE-VALUE details.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._metadata import FlextLdifUtilitiesMetadataMatch

        part = FlextLdifUtilitiesMetadataMatch
        return part.extract_single_value_details(definition)

    @staticmethod
    def extract_sup_details(definition: str) -> t.MutableFeatureFlagMapping:
        """Extract SUP details.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._metadata import FlextLdifUtilitiesMetadataMatch

        part = FlextLdifUtilitiesMetadataMatch
        return part.extract_sup_details(definition)


class _FlextLdifUtilitiesMetadataNameDesc:
    """Calls to ``FlextLdifUtilitiesMetadataNameDesc``."""

    @staticmethod
    def extract_desc_details(definition: str) -> t.MutableFeatureFlagMapping:
        """Extract DESC details.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._metadata import FlextLdifUtilitiesMetadataNameDesc

        part = FlextLdifUtilitiesMetadataNameDesc
        return part.extract_desc_details(definition)

    @staticmethod
    def extract_name_details(definition: str) -> t.MutableAttributeMapping:
        """Extract NAME format details.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._metadata import FlextLdifUtilitiesMetadataNameDesc

        part = FlextLdifUtilitiesMetadataNameDesc
        return part.extract_name_details(definition)


class _FlextLdifUtilitiesMetadataPrefix:
    """Calls to ``FlextLdifUtilitiesMetadataPrefix``."""

    @staticmethod
    def extract_prefix_details(definition: str) -> t.MutableStrMapping:
        """Extract attribute/ObjectClass prefix details.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._metadata import FlextLdifUtilitiesMetadataPrefix

        part = FlextLdifUtilitiesMetadataPrefix
        return part.extract_prefix_details(definition)


class _FlextLdifUtilitiesMetadataSchemaAnalysis:
    """Calls to ``FlextLdifUtilitiesMetadataSchemaAnalysis``."""

    @staticmethod
    def analyze_schema_formatting(
        definition: str,
    ) -> p.Ldif.SchemaFormatDetails:
        """Analyze schema definition to extract ALL formatting details.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._metadata import (
            FlextLdifUtilitiesMetadataSchemaAnalysis,
        )

        part = FlextLdifUtilitiesMetadataSchemaAnalysis
        return part.analyze_schema_formatting(definition)

    @staticmethod
    def preserve_schema_formatting(
        metadata: m.Ldif.ServerMetadata,
        definition: str,
    ) -> None:
        """Preserve complete schema formatting details for round-trip."""
        from flext_ldif._utilities._metadata import (
            FlextLdifUtilitiesMetadataSchemaAnalysis,
        )

        part = FlextLdifUtilitiesMetadataSchemaAnalysis
        part.preserve_schema_formatting(metadata, definition)


class _FlextLdifUtilitiesMetadataSpacing:
    """Calls to ``FlextLdifUtilitiesMetadataSpacing``."""

    @staticmethod
    def spacing_before(definition: str, position: int) -> str:
        """Return the whitespace that ends right before ``position``.

        The part documents the rest.

        """
        from flext_ldif._utilities._metadata import FlextLdifUtilitiesMetadataSpacing

        part = FlextLdifUtilitiesMetadataSpacing
        return part.spacing_before(definition, position)

    @staticmethod
    def token_details(
        definition: str, token: t.RegexPattern, key: str
    ) -> t.MutableFeatureFlagMapping:
        """Return whether one token occurs and the whitespace before it.

        The part documents the rest.

        """
        from flext_ldif._utilities._metadata import FlextLdifUtilitiesMetadataSpacing

        part = FlextLdifUtilitiesMetadataSpacing
        return part.token_details(definition, token, key)


class _FlextLdifUtilitiesMetadataSyntaxOrigin:
    """Calls to ``FlextLdifUtilitiesMetadataSyntaxOrigin``."""

    @staticmethod
    def extract_obsolete_details(
        definition: str,
    ) -> MutableMapping[str, bool | int | str | None]:
        """Extract OBSOLETE details.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._metadata import (
            FlextLdifUtilitiesMetadataSyntaxOrigin,
        )

        part = FlextLdifUtilitiesMetadataSyntaxOrigin
        return part.extract_obsolete_details(definition)

    @staticmethod
    def extract_oid_details(definition: str) -> t.MutableStrMapping:
        """Extract OID and spacing details.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._metadata import (
            FlextLdifUtilitiesMetadataSyntaxOrigin,
        )

        part = FlextLdifUtilitiesMetadataSyntaxOrigin
        return part.extract_oid_details(definition)

    @staticmethod
    def extract_syntax_details(definition: str) -> t.MutableOptionalFeatureFlagMapping:
        """Extract SYNTAX formatting details.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._metadata import (
            FlextLdifUtilitiesMetadataSyntaxOrigin,
        )

        part = FlextLdifUtilitiesMetadataSyntaxOrigin
        return part.extract_syntax_details(definition)

    @staticmethod
    def extract_x_origin_details(
        definition: str,
    ) -> t.MutableOptionalFeatureFlagMapping:
        """Extract X-ORIGIN details.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._metadata import (
            FlextLdifUtilitiesMetadataSyntaxOrigin,
        )

        part = FlextLdifUtilitiesMetadataSyntaxOrigin
        return part.extract_x_origin_details(definition)


class _FlextLdifUtilitiesMetadataTracking:
    """Calls to ``FlextLdifUtilitiesMetadataTracking``."""

    @staticmethod
    def track_boolean_conversion(
        metadata: p.Ldif.ServerMetadata,
        attr_name: str,
        original_value: str,
        converted_value: str,
        format_direction: str = "OID->RFC",
    ) -> None:
        """Track boolean conversion for round-trip support."""
        from flext_ldif._utilities._metadata import FlextLdifUtilitiesMetadataTracking

        part = FlextLdifUtilitiesMetadataTracking
        part.track_boolean_conversion(
            metadata, attr_name, original_value, converted_value, format_direction
        )


class FlextLdifUtilitiesMetadata(
    _FlextLdifUtilitiesMetadataBuilders,
    _FlextLdifUtilitiesMetadataEntryStats,
    _FlextLdifUtilitiesMetadataJsonCore,
    _FlextLdifUtilitiesMetadataMatch,
    _FlextLdifUtilitiesMetadataNameDesc,
    _FlextLdifUtilitiesMetadataPrefix,
    _FlextLdifUtilitiesMetadataSchemaAnalysis,
    _FlextLdifUtilitiesMetadataSpacing,
    _FlextLdifUtilitiesMetadataSyntaxOrigin,
    _FlextLdifUtilitiesMetadataTracking,
):
    """Facade for metadata utilities."""


__all__: list[str] = ["FlextLdifUtilitiesMetadata"]
