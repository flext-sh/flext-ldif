# AUTO-GENERATED FILE — Regenerate with: make check
"""Extracted facade class from FlextLdifUtilities.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import MutableSequence, Sequence
    from typing import TypeIs

    from flext_ldif import c, p, t


class _FlextLdifUtilitiesACLExtensions:
    """Calls to ``FlextLdifUtilitiesACLExtensions``."""

    @staticmethod
    def extract_bind_rules_from_extensions(
        extensions: t.Ldif.MutableMetadataMapping | None,
        rule_config: Sequence[tuple[str, str, str | None]],
        *,
        tuple_length: int = 2,
    ) -> MutableSequence[str]:
        """Extract and format bind rules from metadata extensions.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._acl import FlextLdifUtilitiesACLExtensions

        part = FlextLdifUtilitiesACLExtensions
        return part.extract_bind_rules_from_extensions(
            extensions, rule_config, tuple_length=tuple_length
        )

    @staticmethod
    def extract_target_extensions(
        extensions: t.Ldif.MetadataInputMapping | None,
        target_config: t.StrPairSequence,
    ) -> MutableSequence[str]:
        """Extract and format target extensions from metadata extensions.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._acl import FlextLdifUtilitiesACLExtensions

        part = FlextLdifUtilitiesACLExtensions
        return part.extract_target_extensions(extensions, target_config)

    @staticmethod
    def format_conversion_comments(
        extensions: t.Ldif.MetadataInputMapping | None,
        converted_from_key: str,
        comments_key: str,
    ) -> MutableSequence[str]:
        """Extract conversion comments from metadata extensions.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._acl import FlextLdifUtilitiesACLExtensions

        part = FlextLdifUtilitiesACLExtensions
        return part.format_conversion_comments(
            extensions, converted_from_key, comments_key
        )


class _FlextLdifUtilitiesACLExtract:
    """Calls to ``FlextLdifUtilitiesACLExtract``."""

    @staticmethod
    def extract_bind_rules(
        content: str,
        bind_patterns: t.MutableStrMapping | None = None,
    ) -> MutableSequence[t.MutableStrMapping]:
        """Extract bind rules from ACL content.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._acl import FlextLdifUtilitiesACLExtract

        part = FlextLdifUtilitiesACLExtract
        return part.extract_bind_rules(content, bind_patterns)

    @staticmethod
    def extract_component(content: str, pattern: str, group: int = 1) -> str | None:
        """Extract single ACL component using regex pattern.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._acl import FlextLdifUtilitiesACLExtract

        part = FlextLdifUtilitiesACLExtract
        return part.extract_component(content, pattern, group)

    @staticmethod
    def extract_permissions(
        content: str,
        allow_deny_pattern: str,
        ops_separator: str = ",",
        action_filter: str | None = None,
    ) -> MutableSequence[str]:
        """Extract permissions from ACL content using configurable patterns.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._acl import FlextLdifUtilitiesACLExtract

        part = FlextLdifUtilitiesACLExtract
        return part.extract_permissions(
            content, allow_deny_pattern, ops_separator, action_filter
        )


class _FlextLdifUtilitiesACLFormat:
    """Calls to ``FlextLdifUtilitiesACLFormat``."""

    @staticmethod
    def build_aci_target_clause(
        target_attributes: MutableSequence[str] | None,
        target_dn: str | None = None,
        separator: str = " || ",
    ) -> str:
        """Build ACI targetattr clause.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._acl import FlextLdifUtilitiesACLFormat

        part = FlextLdifUtilitiesACLFormat
        return part.build_aci_target_clause(target_attributes, target_dn, separator)

    @staticmethod
    def build_metadata_extensions(
        settings: p.Ldif.AclMetadataConfig,
    ) -> t.Ldif.MutableMetadataMapping:
        """Build ServerMetadata extensions for ACL.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._acl import FlextLdifUtilitiesACLFormat

        part = FlextLdifUtilitiesACLFormat
        return part.build_metadata_extensions(settings)

    @staticmethod
    def format_aci_line(settings: p.Ldif.AciLineFormatConfig) -> str:
        """Format complete ACI line from components.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._acl import FlextLdifUtilitiesACLFormat

        part = FlextLdifUtilitiesACLFormat
        return part.format_aci_line(settings)

    @staticmethod
    def format_aci_subject(
        _subject_type: str,
        subject_value: str,
        bind_operator: str = "userdn",
    ) -> str:
        """Format ACL subject into ACI bind rule format.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._acl import FlextLdifUtilitiesACLFormat

        part = FlextLdifUtilitiesACLFormat
        return part.format_aci_subject(_subject_type, subject_value, bind_operator)

    @staticmethod
    def sanitize_acl_name(raw_name: str, max_length: int = 128) -> tuple[str, bool]:
        """Sanitize ACL name for ACI format.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._acl import FlextLdifUtilitiesACLFormat

        part = FlextLdifUtilitiesACLFormat
        return part.sanitize_acl_name(raw_name, max_length)

    @staticmethod
    def split_acl_line(acl_line: str) -> tuple[str, str]:
        """Split an ACL line into attribute name and payload.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._acl import FlextLdifUtilitiesACLFormat

        part = FlextLdifUtilitiesACLFormat
        return part.split_acl_line(acl_line)

    @staticmethod
    def validate_aci_format(
        acl_line: str,
        aci_prefix: str = "aci:",
    ) -> tuple[bool, str]:
        """Validate and extract ACI content from line.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._acl import FlextLdifUtilitiesACLFormat

        part = FlextLdifUtilitiesACLFormat
        return part.validate_aci_format(acl_line, aci_prefix)


class _FlextLdifUtilitiesACLParse:
    """Calls to ``FlextLdifUtilitiesACLParse``."""

    @staticmethod
    def build_aci_subject(
        bind_rules_data: MutableSequence[t.MutableStrMapping],
        subject_type_map: t.MutableStrMapping,
        special_values: t.MutableStrPairMapping,
    ) -> tuple[str, str]:
        """Build an ACL subject from bind rules using configurable maps.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._acl import FlextLdifUtilitiesACLParse

        part = FlextLdifUtilitiesACLParse
        return part.build_aci_subject(bind_rules_data, subject_type_map, special_values)

    @staticmethod
    def parse_aci(
        acl_line: str,
        settings: p.Ldif.AciParserConfig,
    ) -> p.Result[p.Ldif.Acl]:
        """Parse an ACI line using server-specific settings.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._acl import FlextLdifUtilitiesACLParse

        part = FlextLdifUtilitiesACLParse
        return part.parse_aci(acl_line, settings)

    @staticmethod
    def parse_targetattr(
        targetattr_str: str | None,
        separator: str = "||",
    ) -> tuple[MutableSequence[str], str]:
        """Split a targetattr specification into attributes and target DN.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._acl import FlextLdifUtilitiesACLParse

        part = FlextLdifUtilitiesACLParse
        return part.parse_targetattr(targetattr_str, separator)


class _FlextLdifUtilitiesACLPermissions:
    """Calls to ``FlextLdifUtilitiesACLPermissions``."""

    @staticmethod
    def build_mapped_permissions_dict(
        mapped_perms: t.MutableBoolMapping,
        mapping: t.MutableStrMapping,
    ) -> t.MutableOptionalBoolMapping:
        """Build a permission dictionary from a source-to-mapped key table.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._acl import FlextLdifUtilitiesACLPermissions

        part = FlextLdifUtilitiesACLPermissions
        return part.build_mapped_permissions_dict(mapped_perms, mapping)

    @staticmethod
    def build_permissions_dict(
        allow_permissions: MutableSequence[str],
        permission_map: t.MutableStrMapping | None = None,
        deny_permissions: MutableSequence[str] | None = None,
    ) -> t.MutableBoolMapping:
        """Build a permission dictionary from allow and deny lists.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._acl import FlextLdifUtilitiesACLPermissions

        part = FlextLdifUtilitiesACLPermissions
        return part.build_permissions_dict(
            allow_permissions, permission_map, deny_permissions
        )

    @staticmethod
    def filter_supported_permissions(
        permissions: MutableSequence[str],
        supported: set[str] | frozenset[str],
    ) -> MutableSequence[str]:
        """Filter permissions to the supported set.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._acl import FlextLdifUtilitiesACLPermissions

        part = FlextLdifUtilitiesACLPermissions
        return part.filter_supported_permissions(permissions, supported)

    @staticmethod
    def map_oid_to_oud_permissions(
        orig_perms_dict: t.MutableBoolMapping,
    ) -> t.MutableBoolMapping:
        """Map OID permission names to OUD permission names.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._acl import FlextLdifUtilitiesACLPermissions

        part = FlextLdifUtilitiesACLPermissions
        return part.map_oid_to_oud_permissions(orig_perms_dict)

    @staticmethod
    def map_oud_to_oid_permissions(
        orig_perms_dict: t.MutableBoolMapping,
    ) -> t.MutableBoolMapping:
        """Map OUD permission names to OID permission names.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._acl import FlextLdifUtilitiesACLPermissions

        part = FlextLdifUtilitiesACLPermissions
        return part.map_oud_to_oid_permissions(orig_perms_dict)

    @staticmethod
    def normalize_permission_key(key: str) -> str:
        """Normalize a permission key for cross-server ACL mapping.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._acl import FlextLdifUtilitiesACLPermissions

        part = FlextLdifUtilitiesACLPermissions
        return part.normalize_permission_key(key)

    @staticmethod
    def valid_acl_subject_type(value: str) -> TypeIs[c.Ldif.AclSubjectType]:
        """Check whether a string is a valid ACL subject enum value.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._acl import FlextLdifUtilitiesACLPermissions

        part = FlextLdifUtilitiesACLPermissions
        return part.valid_acl_subject_type(value)


class FlextLdifUtilitiesACL(
    _FlextLdifUtilitiesACLExtensions,
    _FlextLdifUtilitiesACLExtract,
    _FlextLdifUtilitiesACLFormat,
    _FlextLdifUtilitiesACLParse,
    _FlextLdifUtilitiesACLPermissions,
):
    """Facade for acl utilities."""


__all__: list[str] = ["FlextLdifUtilitiesACL"]
