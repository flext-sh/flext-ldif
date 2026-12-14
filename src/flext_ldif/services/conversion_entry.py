"""Direct Entry-model conversion concern for server-to-server translation.

Holds the concrete ``_convert_entry`` (satisfying the AclMixin abstract) plus
the conversion state it owns (``dn_registry``, ``base_dn``). Inherits the
metadata / support / schema mixins it depends on so its cross-concern calls
resolve without fragile abstract-method choreography; the order keeps the
support ``_resolve_schema_server`` ahead of the schema stub.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import override

import flext_ldif
from flext_ldif import c, p, t
from flext_ldif.servers import _oid
from flext_ldif.services import (
    FlextLdifConversionMetadata,
    FlextLdifConversionSchemaEntry,
    FlextLdifConversionSupport,
)


class FlextLdifConversionEntry(
    FlextLdifConversionMetadata,
    FlextLdifConversionSupport,
    FlextLdifConversionSchemaEntry,
):
    """Concrete Entry-model conversion (state lives on the support mixin)."""

    @override
    def _convert_entry(
        self,
        source_server: p.Ldif.ServerServer,
        target_server: p.Ldif.ServerServer,
        entry: p.Ldif.Entry,
    ) -> p.Result[t.Ldif.ConvertedModel]:
        """Convert Entry model directly without serialization.

        Returns:
            The resulting ``p.Result[t.Ldif.ConvertedModel]``.

        """
        return self._guard_conversion(
            "Entry",
            lambda: self._convert_entry_core(source_server, target_server, entry),
        )

    def _convert_entry_core(
        self,
        source_server: p.Ldif.ServerServer,
        target_server: p.Ldif.ServerServer,
        entry: p.Ldif.Entry,
    ) -> p.Result[t.Ldif.ConvertedModel]:
        """Convert an entry model between server dialects.

        Returns:
            The resulting ``p.Result[t.Ldif.ConvertedModel]``.

        """
        entry_dn = str(entry.dn) if entry.dn else ""
        valid: bool = flext_ldif.u.Ldif.validate_dn(entry_dn)
        if not valid:
            return flext_ldif.r[t.Ldif.ConvertedModel].fail(
                f"Entry DN failed RFC 4514 validation: {entry_dn}",
            )
        _ = self.dn_registry.register_dn(entry_dn)
        target_server_type = self._resolve_target_server_type(target_server)
        validated_server_type = flext_ldif.u.Ldif.normalize_server_type(
            str(target_server_type)
        )
        source_server_name = source_server.server_type
        source_type_norm = source_server_name.lower()
        target_type_norm = str(target_server_type).lower()
        converted_entry = self._prepare_converted_entry(
            entry,
            validated_server_type,
            source_server_name,
        )
        if source_type_norm != target_type_norm:
            schema_entry_result = self._convert_schema_entry_attributes(
                source_server,
                target_server,
                converted_entry,
            )
            if schema_entry_result.failure:
                return flext_ldif.r[t.Ldif.ConvertedModel].from_failure(
                    schema_entry_result
                )
            converted_entry = schema_entry_result.value
        return self._convert_entry_payload(
            converted_entry,
            source_type_norm,
            target_type_norm,
        )

    @staticmethod
    def _resolve_target_server_type(
        target_server: p.Ldif.ServerServer,
    ) -> c.Ldif.ServerTypes:
        """Resolve the target server type for entry conversion.

        Returns:
            The resulting ``c.Ldif.ServerTypes``.

        """
        if target_server.server_type != c.IDENTIFIER_UNKNOWN:
            return c.Ldif.ServerTypes(
                flext_ldif.u.Ldif.normalize_server_type(target_server.server_type),
            )
        return c.Ldif.ServerTypes.RFC

    def _prepare_converted_entry(
        self,
        entry: p.Ldif.Entry,
        validated_server_type: c.Ldif.ServerTypes,
        source_server_name: str,
    ) -> p.Ldif.Entry:
        """Copy entry and attach conversion metadata.

        Returns:
            The resulting ``m.Ldif.Entry``.

        """
        metadata_for_analysis: p.Ldif.ServerMetadata | t.MutableJsonMapping | None = (
            entry.metadata
            if isinstance(entry.metadata, (flext_ldif.m.Ldif.ServerMetadata, dict))
            else None
        )
        conversion_analysis = self._analyze_metadata_for_conversion(
            metadata_for_analysis,
            validated_server_type,
        )
        updated_entry: p.Ldif.Entry = self._update_entry_metadata(
            entry.model_copy(deep=True),
            validated_server_type,
            str(conversion_analysis) if conversion_analysis else None,
            source_server_name,
        )
        return updated_entry

    def _convert_entry_payload(
        self,
        converted_entry: p.Ldif.Entry,
        source_type_norm: str,
        target_type_norm: str,
    ) -> p.Result[t.Ldif.ConvertedModel]:
        """Transform entry attributes, ACLs, and schema DN.

        Returns:
            The resulting ``p.Result[t.Ldif.ConvertedModel]``.

        """
        transformed_attributes = (
            flext_ldif.u.Ldif.transform_entry_attributes_between_oid_rfc(
                converted_entry,
                source_type_norm,
                target_type_norm,
            )
        )
        if transformed_attributes is not None:
            converted_entry = converted_entry.model_copy(
                update={
                    "attributes": flext_ldif.m.Ldif.Attributes.model_validate({
                        "attributes": transformed_attributes,
                        "attribute_metadata": {},
                        "metadata": None,
                    }),
                },
            )
        acl_conversion = _oid.FlextLdifServersOidAclPipeline.apply_to_entry(
            converted_entry,
            self.acl_conversion,
            source_server_type=source_type_norm,
            target_server_type=target_type_norm,
        )
        if acl_conversion.failure:
            return flext_ldif.r[t.Ldif.ConvertedModel].from_failure(acl_conversion)
        converted_entry = self._transform_entry_dn(
            acl_conversion.value,
            source_type_norm,
            target_type_norm,
        )
        return flext_ldif.r[t.Ldif.ConvertedModel].ok(converted_entry)

    @staticmethod
    def _transform_entry_dn(
        converted_entry: p.Ldif.Entry,
        source_type_norm: str,
        target_type_norm: str,
    ) -> p.Ldif.Entry:
        """Transform schema DN when moving between OID and RFC dialects.

        Returns:
            The resulting ``m.Ldif.Entry``.

        """
        transformed_dn = flext_ldif.u.Ldif.transform_schema_dn_between_oid_rfc(
            converted_entry,
            source_type_norm,
            target_type_norm,
        )
        if transformed_dn is None:
            return converted_entry
        updated_entry: p.Ldif.Entry = converted_entry.model_copy(
            update={"dn": flext_ldif.m.Ldif.DN(value=transformed_dn, metadata={})},
        )
        return updated_entry


__all__: list[str] = ["FlextLdifConversionEntry"]
