"""LDIF metadata JSON normalization core utilities.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import Mapping, MutableSequence
from typing import TYPE_CHECKING

from flext_cli import u

import flext_ldif
from flext_ldif import t

if TYPE_CHECKING:
    from collections.abc import Sequence

    from flext_ldif import p


class FlextLdifUtilitiesMetadataJsonCore:
    """Canonical JSON/metadata normalization primitives."""

    @staticmethod
    def dump_json_payload(value: t.JsonPayload | None) -> str:
        """Serialize any CLI JSON-compatible payload through the canonical DSL.

        Returns:
            The resulting ``str``.

        """
        if value is None:
            return flext_ldif.c.DEFAULT_EMPTY_STRING
        payload_json: str = flext_ldif.FlextLdifModels.Cli.CliNormalizedJson(
            u.Cli.JSON_VALUE_ADAPTER.validate_python(u.to_jsonable_python(value)),
        ).model_dump_json()
        return payload_json

    @staticmethod
    def dump_dynamic_metadata(value: t.Ldif.MetadataInputMapping | None) -> str:
        """Serialize metadata-shaped mappings to a canonical JSON string.

        Returns:
            The resulting ``str``.

        """
        if not value:
            return flext_ldif.c.DEFAULT_EMPTY_STRING
        dumped: str = FlextLdifUtilitiesMetadataJsonCore.dump_json_payload(dict(value))
        return dumped

    @staticmethod
    def _add_to_dict_metadata(
        metadata: t.Ldif.MutableMetadataMapping,
        metadata_key: str,
        item_data: t.JsonValue,
    ) -> None:
        """Add item to dict metadata."""
        value = metadata.get(metadata_key)
        if isinstance(value, Mapping) and isinstance(item_data, Mapping):
            merged_value = dict(
                u.Cli.JSON_MAPPING_ADAPTER.validate_python({
                    inner_key: u.normalize_to_json_value(inner_value)
                    for inner_key, inner_value in value.items()
                }),
            )
            for write_option_key, inner_value in item_data.items():
                merged_value[write_option_key] = u.normalize_to_json_value(inner_value)
            metadata[metadata_key] = merged_value
            return
        metadata[metadata_key] = u.normalize_to_json_value(item_data)

    @staticmethod
    def _get_metadata_dict(
        model: p.Ldif.ModelWithValidationMetadata,
    ) -> t.Ldif.MutableMetadataMapping:
        """Get mutable metadata dict from model.

        Returns:
            The resulting ``t.Ldif.MutableMetadataMapping``.

        """
        metadata_obj = getattr(model, "validation_metadata", None)
        if metadata_obj is None:
            metadata_obj = flext_ldif.FlextLdifModels.Metadata(attributes={})
        if isinstance(metadata_obj, flext_ldif.FlextLdifModels.Metadata):
            return {
                key: u.normalize_to_json_value(value)
                for key, value in metadata_obj.attributes.items()
            }
        return {}

    @staticmethod
    def _is_metadata_scalar(value: t.JsonPayload | None) -> bool:
        return value is None or isinstance(value, flext_ldif.c.PRIMITIVES_TYPES)

    @staticmethod
    def _normalize_dict_list(
        values: Sequence[t.JsonValue],
    ) -> MutableSequence[t.JsonValue]:

        normalized: MutableSequence[t.JsonValue] = []
        for item in values:
            normalized.append(u.normalize_to_json_value(item))
        return normalized

    @staticmethod
    def _update_conversion_path(
        metadata: t.Ldif.MutableMetadataMapping,
        update_conversion_path: str,
    ) -> None:
        """Update conversion_path in metadata."""
        if "conversion_path" not in metadata:
            metadata["conversion_path"] = update_conversion_path
        else:
            current_path_obj = metadata["conversion_path"]
            if (
                isinstance(current_path_obj, str)
                and update_conversion_path not in current_path_obj
            ):
                metadata["conversion_path"] = (
                    f"{current_path_obj}->{update_conversion_path}"
                )


__all__: list[str] = ["FlextLdifUtilitiesMetadataJsonCore"]
