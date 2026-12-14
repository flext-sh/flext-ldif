"""OUD entry — Schema definition write normalization.

Per AGENTS.md §2.3 (MRO Composition) + §3.1 (200-LOC cap): one of the
domain-specific Mixins composed into ``FlextLdifServersOudHelpers``.

RFC 4512 § 2.5.1 defines the ``SYNTAX`` property of a schema definition as an
unquoted ``noidlen``. Source dialects that quote the numeric OID (e.g. OID
schema dumps) serialize ``cn=schema`` modify values that OUD 14.1.2.1.0
rejects with ``invalidAttributeSyntax`` (21). Phase-aware OUD writes
therefore re-serialize ``attributetypes``/``objectclasses`` values through
the canonical source-parse → target-write cycle; same-server round trips
restore the original definition bytes unchanged.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import MutableMapping, MutableSequence
from typing import TYPE_CHECKING

import flext_ldif
from flext_ldif import c, p, t, u

if TYPE_CHECKING:
    from typing import ClassVar


class FlextLdifServersOudSchemaWrite:
    """OUD Schema write normalization for phase-aware OUD writes."""

    _module_logger: ClassVar[p.Logger] = u.fetch_logger(__name__)

    _SCHEMA_DEFINITION_ATTRS: ClassVar[frozenset[str]] = frozenset({
        c.Ldif.ATTRIBUTE_TYPES.lower(),
        c.Ldif.OBJECT_CLASSES.lower(),
    })

    @classmethod
    def normalize_schema_definitions_for_write(
        cls,
        entry: p.Ldif.Entry,
        *,
        registry: p.Registry,
    ) -> p.Result[p.Ldif.Entry]:
        """Canonicalize schema definitions through the source→OUD write cycle.

        Non-schema entries and definitions already in OUD-canonical form pass
        through unchanged; values that fail to parse or serialize for OUD fail
        the write loudly.

        Returns:
            The resulting ``p.Result[p.Ldif.Entry]``.

        """
        if not cls.carries_schema_definitions(entry):
            return flext_ldif.r[p.Ldif.Entry].ok(entry)
        servers_result = cls._resolve_write_schema_servers(entry, registry=registry)
        if servers_result.failure:
            return flext_ldif.r[p.Ldif.Entry].from_failure(servers_result)
        source_schema, target_schema = servers_result.value
        attributes_result = cls._normalize_schema_attributes(
            entry,
            source_schema,
            target_schema,
        )
        if attributes_result.failure:
            return flext_ldif.r[p.Ldif.Entry].from_failure(attributes_result)
        return cls._normalize_schema_change_operations(
            attributes_result.value,
            source_schema,
            target_schema,
        )

    @classmethod
    def carries_schema_definitions(cls, entry: p.Ldif.Entry) -> bool:
        """Detect schema definition values in attributes or change operations.

        Returns:
            The resulting ``bool``.

        """
        attribute_names: set[str] = (
            {name.lower() for name in entry.attributes.attributes}
            if entry.attributes is not None
            else set()
        )
        change_operation_names = {
            change_operation.attribute.lower()
            for change_operation in entry.change_operations
        }
        return bool(
            attribute_names & cls._SCHEMA_DEFINITION_ATTRS
            or change_operation_names & cls._SCHEMA_DEFINITION_ATTRS,
        )

    @staticmethod
    def _resolve_write_schema_servers(
        entry: p.Ldif.Entry,
        *,
        registry: p.Registry,
    ) -> p.Result[tuple[p.Ldif.SchemaServer, p.Ldif.SchemaServer]]:
        """Resolve (source, target) schema servers for the entry provenance.

        Returns:
            The resulting ``p.Result[tuple[p.Ldif.SchemaServer,
                p.Ldif.SchemaServer]]``.

        """
        source_type: str = (
            entry.metadata.server_type
            if entry.metadata is not None
            else c.Ldif.ServerTypes.OUD.value
        )
        try:
            source_type = u.Ldif.normalize_server_type(source_type).value
        except ValueError as exc:
            return flext_ldif.r[
                tuple[p.Ldif.SchemaServer, p.Ldif.SchemaServer]
            ].fail_op(
                "resolve source schema for OUD write",
                exc,
            )
        schemas: MutableSequence[p.Ldif.SchemaServer] = []
        for name in (source_type, c.Ldif.ServerTypes.OUD.value):
            result = registry.fetch_plugin(c.Ldif.SERVERS, name)
            if result.failure:
                return flext_ldif.r[
                    tuple[p.Ldif.SchemaServer, p.Ldif.SchemaServer]
                ].from_failure(result)
            server = result.value
            if not isinstance(server, p.Ldif.ServerServer):
                return flext_ldif.r[
                    tuple[p.Ldif.SchemaServer, p.Ldif.SchemaServer]
                ].fail_op(
                    "resolve schema for OUD write",
                    "Stored dialect lacks server capability",
                )
            schemas.append(server.schema_server)
        return flext_ldif.r[tuple[p.Ldif.SchemaServer, p.Ldif.SchemaServer]].ok((
            schemas[0],
            schemas[1],
        ))

    @classmethod
    def _normalize_schema_attributes(
        cls,
        entry: p.Ldif.Entry,
        source_schema: p.Ldif.SchemaServer,
        target_schema: p.Ldif.SchemaServer,
    ) -> p.Result[p.Ldif.Entry]:
        """Re-serialize schema definition attribute values for OUD.

        Returns:
            The resulting ``p.Result[p.Ldif.Entry]``.

        """
        if entry.attributes is None:
            return flext_ldif.r[p.Ldif.Entry].ok(entry)
        normalized_values: t.MutableStrSequenceMapping = {}
        for attr_name, values in entry.attributes.attributes.items():
            if attr_name.lower() not in cls._SCHEMA_DEFINITION_ATTRS:
                continue
            new_values: list[str] = []
            for value in values:
                normalized_result = cls._normalize_definition_value(
                    value,
                    attr_name=attr_name,
                    source_schema=source_schema,
                    target_schema=target_schema,
                )
                if normalized_result.failure:
                    return flext_ldif.r[p.Ldif.Entry].from_failure(normalized_result)
                new_values.append(normalized_result.value)
            if new_values != list(values):
                normalized_values[attr_name] = new_values
        if not normalized_values:
            return flext_ldif.r[p.Ldif.Entry].ok(entry)
        merged_attributes: t.MutableStrSequenceMapping = dict(
            entry.attributes.attributes.items(),
        )
        merged_attributes.update(normalized_values)
        pruned_metadata: MutableMapping[str, t.MutableAttributeMapping] = {
            attr_name: attribute_metadata
            for attr_name, attribute_metadata in (
                entry.attributes.attribute_metadata or {}
            ).items()
            if attr_name.lower() not in normalized_values
        }
        return flext_ldif.r[p.Ldif.Entry].ok(
            entry.model_copy(
                update={
                    "attributes": flext_ldif.m.Ldif.Attributes.model_validate({
                        "attributes": merged_attributes,
                        "attribute_metadata": pruned_metadata,
                        "metadata": entry.attributes.metadata,
                    }),
                },
            ),
        )

    @classmethod
    def _normalize_schema_change_operations(
        cls,
        entry: p.Ldif.Entry,
        source_schema: p.Ldif.SchemaServer,
        target_schema: p.Ldif.SchemaServer,
    ) -> p.Result[p.Ldif.Entry]:
        """Re-serialize schema definition values inside modify blocks.

        Returns:
            The resulting ``p.Result[p.Ldif.Entry]``.

        """
        if not entry.change_operations:
            return flext_ldif.r[p.Ldif.Entry].ok(entry)
        normalized_operations: MutableSequence[p.Ldif.ChangeOperation] = []
        changed = False
        for change_operation in entry.change_operations:
            if change_operation.attribute.lower() not in cls._SCHEMA_DEFINITION_ATTRS:
                normalized_operations.append(change_operation)
                continue
            new_values: MutableSequence[p.Ldif.ChangeOperationValue] = []
            for value_data in change_operation.values:
                normalized_result = cls._normalize_definition_value(
                    value_data.value,
                    attr_name=change_operation.attribute,
                    source_schema=source_schema,
                    target_schema=target_schema,
                )
                if normalized_result.failure:
                    return flext_ldif.r[p.Ldif.Entry].from_failure(normalized_result)
                if normalized_result.value != value_data.value:
                    changed = True
                new_values.append(
                    value_data.model_copy(
                        update={
                            "value": normalized_result.value,
                            "value_origin": c.Ldif.ValueOrigin.PLAIN,
                            "raw_value": None,
                        },
                    ),
                )
            normalized_operations.append(
                change_operation.model_copy(update={"values": new_values}),
            )
        if not changed:
            return flext_ldif.r[p.Ldif.Entry].ok(entry)
        return flext_ldif.r[p.Ldif.Entry].ok(
            entry.model_copy(update={"change_operations": normalized_operations}),
        )

    @classmethod
    def _normalize_definition_value(
        cls,
        value: str,
        attr_name: str,
        source_schema: p.Ldif.SchemaServer,
        target_schema: p.Ldif.SchemaServer,
    ) -> p.Result[str]:
        """Canonicalize one schema definition through source-parse→OUD-write.

        Returns:
            The resulting ``p.Result[str]``.

        """
        if attr_name.lower() == c.Ldif.ATTRIBUTE_TYPES.lower():
            parse_result = source_schema.parse_attribute(value)
            if parse_result.failure:
                return flext_ldif.r[str].fail_op(
                    f"parse {attr_name} definition for OUD write",
                    parse_result.error,
                )
            write_result = target_schema.write_attribute(parse_result.value)
        else:
            parse_result_oc = source_schema.parse_objectclass(value)
            if parse_result_oc.failure:
                return flext_ldif.r[str].fail_op(
                    f"parse {attr_name} definition for OUD write",
                    parse_result_oc.error,
                )
            write_result = target_schema.write_objectclass(parse_result_oc.value)
        if write_result.failure:
            return flext_ldif.r[str].fail_op(
                f"serialize {attr_name} definition for OUD write",
                write_result.error,
            )
        return write_result


__all__: list[str] = ["FlextLdifServersOudSchemaWrite"]
