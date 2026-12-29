# AUTO-GENERATED FILE — Regenerate with: make check
"""Extracted facade class from FlextLdifUtilities.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import MutableSequence

    from flext_ldif import FlextLdifModels, c, p, t
    from flext_ldif._models import FlextLdifModelsDomainEntryControl


class _FlextLdifUtilitiesParserMetadata:
    """Calls to ``FlextLdifUtilitiesParserMetadata``."""

    @staticmethod
    def build_rfc_entry_metadata(
        dn: str,
        raw_record_lines: MutableSequence[str],
        comments: MutableSequence[str],
        *,
        dn_was_base64: bool = False,
    ) -> FlextLdifModels.Ldif.ServerMetadata:
        """Build RFC metadata for a parsed LDIF record.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._parser import FlextLdifUtilitiesParserMetadata

        part = FlextLdifUtilitiesParserMetadata
        return part.build_rfc_entry_metadata(
            dn, raw_record_lines, comments, dn_was_base64=dn_was_base64
        )

    @staticmethod
    def ext(metadata: t.Ldif.MetadataInputMapping) -> t.MutableStrSequenceMapping:
        """Extract extension information from parsed metadata.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._parser import FlextLdifUtilitiesParserMetadata

        part = FlextLdifUtilitiesParserMetadata
        return part.ext(metadata)


class _FlextLdifUtilitiesParserRecord:
    """Calls to ``FlextLdifUtilitiesParserRecord``."""

    @staticmethod
    def finalize_change_operation(
        current_op: p.Ldif.ChangeOperation | None,
        change_operations: MutableSequence[p.Ldif.ChangeOperation],
    ) -> None:
        """Append a pending modify block when present."""
        from flext_ldif._utilities._parser import FlextLdifUtilitiesParserRecord

        part = FlextLdifUtilitiesParserRecord
        part.finalize_change_operation(current_op, change_operations)

    @staticmethod
    def parse_ldif_record(
        lines: MutableSequence[str],
    ) -> p.Result[p.Ldif.Entry]:
        """Parse a single unfolded LDIF record into Entry.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._parser import FlextLdifUtilitiesParserRecord

        part = FlextLdifUtilitiesParserRecord
        return part.parse_ldif_record(lines)


class _FlextLdifUtilitiesParserRecords:
    """Calls to ``FlextLdifUtilitiesParserRecords``."""

    @staticmethod
    def split_ldif_records(
        ldif_content: str,
    ) -> MutableSequence[MutableSequence[str]]:
        """Split unfolded LDIF content into record blocks.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._parser import FlextLdifUtilitiesParserRecords

        part = FlextLdifUtilitiesParserRecords
        return part.split_ldif_records(ldif_content)

    @staticmethod
    def split_numbered_records(
        ldif_content: str,
    ) -> MutableSequence[MutableSequence[tuple[int, str]]]:
        """Split unfolded LDIF content into records of numbered lines.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._parser import FlextLdifUtilitiesParserRecords

        part = FlextLdifUtilitiesParserRecords
        return part.split_numbered_records(ldif_content)

    @staticmethod
    def unfold_lines(ldif_content: str) -> MutableSequence[str]:
        """Unfold LDIF lines folded across multiple lines per RFC 2849 §3.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._parser import FlextLdifUtilitiesParserRecords

        part = FlextLdifUtilitiesParserRecords
        return part.unfold_lines(ldif_content)

    @staticmethod
    def unfold_numbered_lines(ldif_content: str) -> MutableSequence[tuple[int, str]]:
        """Unfold LDIF lines per RFC 2849 §3, keeping each line's position.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._parser import FlextLdifUtilitiesParserRecords

        part = FlextLdifUtilitiesParserRecords
        return part.unfold_numbered_lines(ldif_content)


class _FlextLdifUtilitiesParserSchemaFields:
    """Calls to ``FlextLdifUtilitiesParserSchemaFields``."""

    @staticmethod
    def extract_boolean_flag(
        definition: str,
        pattern: t.Ldif.RegexPattern | str,
    ) -> bool:
        """Check if boolean flag exists in definition.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._parser import FlextLdifUtilitiesParserSchemaFields

        part = FlextLdifUtilitiesParserSchemaFields
        return part.extract_boolean_flag(definition, pattern)

    @staticmethod
    def extract_extensions(definition: str) -> t.MutableStrSequenceMapping:
        """Extract extension information from schema definition string.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._parser import FlextLdifUtilitiesParserSchemaFields

        part = FlextLdifUtilitiesParserSchemaFields
        return part.extract_extensions(definition)

    @staticmethod
    def extract_oid(definition: str) -> p.Result[str]:
        """Extract OID from schema definition string.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._parser import FlextLdifUtilitiesParserSchemaFields

        part = FlextLdifUtilitiesParserSchemaFields
        return part.extract_oid(definition)

    @staticmethod
    def extract_optional_field(
        definition: str,
        pattern: t.Ldif.RegexPattern | str,
        default: str | None = None,
    ) -> str | None:
        """Extract optional field via regex pattern.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._parser import FlextLdifUtilitiesParserSchemaFields

        part = FlextLdifUtilitiesParserSchemaFields
        return part.extract_optional_field(definition, pattern, default)


class _FlextLdifUtilitiesParserValues:
    """Calls to ``FlextLdifUtilitiesParserValues``."""

    @staticmethod
    def build_control(payload: str) -> FlextLdifModelsDomainEntryControl.Control:
        """Parse RFC 2849 control payload into a structured model.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._parser import FlextLdifUtilitiesParserValues

        part = FlextLdifUtilitiesParserValues
        return part.build_control(payload)

    @staticmethod
    def decode_value(remainder: str) -> tuple[str, c.Ldif.ValueOrigin, str | None]:
        """Decode an LDIF value-spec preserving origin details.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._parser import FlextLdifUtilitiesParserValues

        part = FlextLdifUtilitiesParserValues
        return part.decode_value(remainder)

    @staticmethod
    def parse_attribute_line(line: str) -> p.Result[tuple[str, str, bool]]:
        """Parse LDIF attribute line into name, value, and base64 flag.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._parser import FlextLdifUtilitiesParserValues

        part = FlextLdifUtilitiesParserValues
        return part.parse_attribute_line(line)


class FlextLdifUtilitiesParser(
    _FlextLdifUtilitiesParserMetadata,
    _FlextLdifUtilitiesParserRecord,
    _FlextLdifUtilitiesParserRecords,
    _FlextLdifUtilitiesParserSchemaFields,
    _FlextLdifUtilitiesParserValues,
):
    """Facade for parser utilities."""


__all__: list[str] = ["FlextLdifUtilitiesParser"]
