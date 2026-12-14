"""LDIF boolean-conversion tracking metadata utilities.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_cli import u

if TYPE_CHECKING:
    from flext_ldif import p


class FlextLdifUtilitiesMetadataTracking:
    """Track boolean conversions for round-trip delta support."""

    @staticmethod
    def track_boolean_conversion(
        metadata: p.Ldif.ServerMetadata,
        attr_name: str,
        original_value: str,
        converted_value: str,
        format_direction: str = "OID->RFC",
    ) -> None:
        """Track boolean conversion for round-trip support."""
        if format_direction == "OID->RFC":
            source_key = f"{attr_name}:oid_value"
            target_key = f"{attr_name}:rfc_value"
        else:
            source_key = f"{attr_name}:rfc_value"
            target_key = f"{attr_name}:oid_value"
        metadata.boolean_conversions[source_key] = original_value
        metadata.boolean_conversions[target_key] = converted_value
        u.fetch_logger(__name__).debug(
            "Boolean conversion tracked",
            attr_name=attr_name,
            format_direction=format_direction,
        )


__all__: list[str] = ["FlextLdifUtilitiesMetadataTracking"]
