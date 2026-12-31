# AUTO-GENERATED FILE — Regenerate with: make check
"""Extracted facade class from FlextLdifUtilities.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import MutableSequence

    from flext_ldif import c, p, t


class _FlextLdifUtilitiesServerConfig:
    """Calls to ``FlextLdifUtilitiesServerConfig``."""

    @staticmethod
    def matches(server_type: str, *allowed_types: str) -> bool:
        """Check if a server type matches any of the allowed types.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._server import FlextLdifUtilitiesServerConfig

        part = FlextLdifUtilitiesServerConfig
        return part.matches(server_type, *allowed_types)

    @staticmethod
    def normalize_server_type(server_type: str) -> c.Ldif.ServerTypes:
        """Normalize server type string to canonical ServerTypes enum member.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._server import FlextLdifUtilitiesServerConfig

        part = FlextLdifUtilitiesServerConfig
        return part.normalize_server_type(server_type)

    @staticmethod
    def resolve_all_server_types() -> MutableSequence[str]:
        """Get all supported server type values.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._server import FlextLdifUtilitiesServerConfig

        part = FlextLdifUtilitiesServerConfig
        return part.resolve_all_server_types()

    @staticmethod
    def resolve_attribute_match_score() -> int:
        """Get attribute match score for server detection.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._server import FlextLdifUtilitiesServerConfig

        part = FlextLdifUtilitiesServerConfig
        return part.resolve_attribute_match_score()

    @staticmethod
    def resolve_confidence_threshold() -> float:
        """Get confidence threshold for server detection.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._server import FlextLdifUtilitiesServerConfig

        part = FlextLdifUtilitiesServerConfig
        return part.resolve_confidence_threshold()

    @staticmethod
    def resolve_server_detection_default_max_lines() -> int:
        """Get default max lines for server detection.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._server import FlextLdifUtilitiesServerConfig

        part = FlextLdifUtilitiesServerConfig
        return part.resolve_server_detection_default_max_lines()

    @staticmethod
    def resolve_server_type_value(name: str) -> str:
        """Get the enum value for a server type by its member name.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._server import FlextLdifUtilitiesServerConfig

        part = FlextLdifUtilitiesServerConfig
        return part.resolve_server_type_value(name)

    @staticmethod
    def validation_rule_flags(
        server_type: str | c.Ldif.ServerTypes,
    ) -> p.Ldif.ServerValidationRules:
        """Resolve validation-rule booleans from the canonical server capability map.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._server import FlextLdifUtilitiesServerConfig

        part = FlextLdifUtilitiesServerConfig
        return part.validation_rule_flags(server_type)


class _FlextLdifUtilitiesServerDetect:
    """Calls to ``FlextLdifUtilitiesServerDetect``."""

    @staticmethod
    def entry_carries_markers(
        entry_dn: str,
        attributes: t.MutableStrSequenceMapping,
        markers: p.Ldif.EntryDetectionMarkers,
    ) -> bool:
        """Detect a dialect entry from its declared DN, attribute and class markers.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._server import FlextLdifUtilitiesServerDetect

        part = FlextLdifUtilitiesServerDetect
        return part.entry_carries_markers(entry_dn, attributes, markers)

    @staticmethod
    def matches_server_patterns(
        value: str | p.Ldif.SchemaAttribute | p.Ldif.SchemaObjectClass,
        settings: p.Ldif.ServerPatternsConfig,
    ) -> bool:
        """Check if value matches server-specific detection patterns.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._server import FlextLdifUtilitiesServerDetect

        part = FlextLdifUtilitiesServerDetect
        return part.matches_server_patterns(value, settings)


class _FlextLdifUtilitiesServerServerType:
    """Calls to ``FlextLdifUtilitiesServerServerType``."""

    @staticmethod
    def extract_server_type_from_constants(
        cls_with_constants: type | None,
    ) -> c.Ldif.ServerTypes | None:
        """Extract server type from a class's Constants.SERVER_TYPE.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._server import FlextLdifUtilitiesServerServerType

        part = FlextLdifUtilitiesServerServerType
        return part.extract_server_type_from_constants(cls_with_constants)

    @staticmethod
    def resolve_parent_server_type(
        nested_class_instance_or_type: type | t.JsonValue,
    ) -> c.Ldif.ServerTypes:
        """Get server_type from parent server class via __qualname__.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._server import FlextLdifUtilitiesServerServerType

        part = FlextLdifUtilitiesServerServerType
        return part.resolve_parent_server_type(nested_class_instance_or_type)


class FlextLdifUtilitiesServer(
    _FlextLdifUtilitiesServerConfig,
    _FlextLdifUtilitiesServerDetect,
    _FlextLdifUtilitiesServerServerType,
):
    """Facade for server utilities."""


__all__: list[str] = ["FlextLdifUtilitiesServer"]
