"""LDIF schema formatting analysis orchestration.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, MutableSequence, Sequence

from flext_cli import u

from flext_ldif import c, m, p, t
from flext_ldif._utilities._metadata import (
    FlextLdifUtilitiesMetadataMatch,
    FlextLdifUtilitiesMetadataNameDesc,
    FlextLdifUtilitiesMetadataPrefix,
    FlextLdifUtilitiesMetadataSyntaxOrigin,
)


class FlextLdifUtilitiesMetadataSchemaAnalysis:
    """Analyze complete schema definition formatting for round-trip fidelity."""

    @staticmethod
    def _extract_field_order(
        definition: str,
    ) -> tuple[MutableSequence[str], t.MutableIntMapping]:
        """Extract field order and positions.

        Returns:
            The resulting ``tuple[MutableSequence[str], t.MutableIntMapping]``.

        """
        field_order: MutableSequence[str] = []
        field_positions: t.MutableIntMapping = {}
        for field_name, pattern in c.Ldif.SCHEMA_FIELD_ORDER_RE.items():
            match = pattern.search(definition)
            if match:
                field_order.append(field_name)
                field_positions[field_name] = match.start()
        return (field_order, field_positions)

    @staticmethod
    def _extract_spacing_between_fields(
        definition: str,
        field_order: MutableSequence[str],
        field_positions: t.MutableIntMapping,
    ) -> t.MutableStrMapping:
        """Extract spacing between fields.

        Returns:
            The resulting ``t.MutableStrMapping``.

        """
        spacing_between: t.MutableStrMapping = {}
        for i in range(len(field_order) - 1):
            field1 = field_order[i]
            field2 = field_order[i + 1]
            pos1 = field_positions.get(field1)
            pos2 = field_positions.get(field2)
            if pos1 is not None and pos2 is not None:
                field1_end_match = c.Ldif.SCHEMA_FIELD_ORDER_RE[field1].search(
                    definition[pos1:],
                )
                if field1_end_match:
                    field1_end = pos1 + field1_end_match.end()
                    spacing = definition[field1_end:pos2]
                    spacing_between[f"{field1}_{field2}"] = spacing
        return spacing_between

    @staticmethod
    def _extract_all_schema_details(
        definition: str,
    ) -> t.Ldif.MutableMetadataMapping:
        """Extract all schema formatting details into combined dict.

        Returns:
            The resulting ``t.Ldif.MutableMetadataMapping``.

        """
        combined: t.Ldif.MutableMetadataMapping = {}
        extractors: Sequence[
            Callable[
                [str],
                Mapping[str, str | bool | int | MutableSequence[str] | None],
            ]
        ] = [
            FlextLdifUtilitiesMetadataPrefix.extract_prefix_details,
            FlextLdifUtilitiesMetadataSyntaxOrigin.extract_oid_details,
            FlextLdifUtilitiesMetadataSyntaxOrigin.extract_syntax_details,
            FlextLdifUtilitiesMetadataNameDesc.extract_name_details,
            FlextLdifUtilitiesMetadataNameDesc.extract_desc_details,
            FlextLdifUtilitiesMetadataSyntaxOrigin.extract_x_origin_details,
            FlextLdifUtilitiesMetadataSyntaxOrigin.extract_obsolete_details,
            FlextLdifUtilitiesMetadataMatch.extract_leading_trailing_spaces,
            FlextLdifUtilitiesMetadataMatch.extract_matching_rule_details,
            FlextLdifUtilitiesMetadataMatch.extract_sup_details,
            FlextLdifUtilitiesMetadataMatch.extract_single_value_details,
        ]
        for extractor in extractors:
            extracted_raw = extractor(definition)
            for write_option_key, value in extracted_raw.items():
                combined[write_option_key] = u.Cli.JSON_VALUE_ADAPTER.validate_python(
                    value,
                )
        field_order, field_positions = (
            FlextLdifUtilitiesMetadataSchemaAnalysis._extract_field_order(definition)
        )
        field_order_payload: t.JsonValueList = list(field_order)
        field_positions_payload: t.JsonDict = dict(field_positions)
        combined["field_order"] = field_order_payload
        combined["field_positions"] = field_positions_payload
        spacing_result = (
            FlextLdifUtilitiesMetadataSchemaAnalysis._extract_spacing_between_fields(
                definition,
                field_order,
                field_positions,
            )
        )
        spacing_payload: t.JsonDict = dict(spacing_result)
        combined["spacing_between_fields"] = spacing_payload
        return combined

    @staticmethod
    def _build_schema_format_model(
        definition: str,
        combined: t.Ldif.MutableMetadataMapping,
    ) -> m.Ldif.SchemaFormatDetails:
        """Build SchemaFormatDetails model from combined details.

        Returns:
            The resulting ``m.Ldif.SchemaFormatDetails``.

        """
        known_fields = {
            "original_string_complete",
            "quotes",
            "spacing",
            "field_order",
            "name_values",
            "x_origin",
            "x_ordered",
        }
        known_field_values: t.Ldif.MutableMetadataMapping = {
            "original_string_complete": definition,
        }
        extension_kwargs: t.Ldif.MutableMetadataMapping = {}
        for write_option_key, value in combined.items():
            if write_option_key in known_fields:
                known_field_values[write_option_key] = value
            else:
                extension_kwargs[write_option_key] = value
        return m.Ldif.SchemaFormatDetails.model_validate(
            {
                **known_field_values,
                "extensions": extension_kwargs,
            },
        )

    @staticmethod
    def analyze_schema_formatting(
        definition: str,
    ) -> p.Ldif.SchemaFormatDetails:
        """Analyze schema definition to extract ALL formatting details.

        Returns:
            The resulting ``m.Ldif.SchemaFormatDetails``.

        """
        combined = FlextLdifUtilitiesMetadataSchemaAnalysis._extract_all_schema_details(
            definition,
        )
        return FlextLdifUtilitiesMetadataSchemaAnalysis._build_schema_format_model(
            definition,
            combined,
        )

    @staticmethod
    def preserve_schema_formatting(
        metadata: m.Ldif.ServerMetadata,
        definition: str,
    ) -> None:
        """Preserve complete schema formatting details for round-trip."""
        # The builder already returns the validated model; it is assigned
        # as built instead of being validated a second time.
        target: m.Ldif.ServerMetadata = metadata
        target.schema_format_details = (
            FlextLdifUtilitiesMetadataSchemaAnalysis._build_schema_format_model(
                definition,
                FlextLdifUtilitiesMetadataSchemaAnalysis._extract_all_schema_details(
                    definition,
                ),
            )
        )


__all__: list[str] = ["FlextLdifUtilitiesMetadataSchemaAnalysis"]
