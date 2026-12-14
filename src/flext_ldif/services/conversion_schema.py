"""Schema-conversion helpers for server-to-server translation.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

import flext_ldif
from flext_ldif import p, s, t

if TYPE_CHECKING:
    from collections.abc import Callable


class FlextLdifConversionSchema(s[p.Ldif.Response], ABC):
    """Schema-conversion helpers shared by the conversion facade."""

    @abstractmethod
    def _resolve_schema_server(
        self,
        server_or_type: p.Ldif.ServerReference | p.Ldif.ServerServer | str,
        *,
        role: str,
    ) -> p.Result[p.Ldif.SchemaServer]:
        """Resolve the schema server for a concrete server endpoint."""
        ...

    @abstractmethod
    def _convert_entry(
        self,
        source_server: p.Ldif.ServerServer,
        target_server: p.Ldif.ServerServer,
        entry: p.Ldif.Entry,
    ) -> p.Result[t.Ldif.ConvertedModel]:
        """Convert an entry through the concrete conversion facade."""
        ...

    def _convert_schema_model_via_entry(
        self,
        source_server: p.Ldif.ServerServer,
        target_server: p.Ldif.ServerServer,
        item: p.Ldif.SchemaAttribute | p.Ldif.SchemaObjectClass,
        source_schema: p.Ldif.SchemaServer,
        target_schema: p.Ldif.SchemaServer,
    ) -> p.Result[t.Ldif.ConvertedModel]:
        """Orchestrate schema conversion through an m.Ldif.Entry intermediary.

        The first converted value feeds the target-schema parse; re-validation
        failures from that parse surface as Result failures (see
        ``_validate_parsed_schema``).

        Returns:
            The resulting ``p.Result[t.Ldif.ConvertedModel]``.

        """
        source_write = self._write_schema_source_value(item, source_schema)
        if source_write.failure:
            return flext_ldif.r[t.Ldif.ConvertedModel].from_failure(source_write)
        _, field_name, source_value = source_write.value
        bridge_entry = self._schema_bridge_entry(
            source_server,
            field_name,
            source_value,
        )
        converted_entry_result = self._convert_entry(
            source_server,
            target_server,
            bridge_entry,
        )
        if converted_entry_result.failure:
            return flext_ldif.r[t.Ldif.ConvertedModel].from_failure(
                converted_entry_result
            )
        converted_values = self._schema_values_from_converted(
            converted_entry_result.value,
            field_name,
        )
        if converted_values.failure:
            return flext_ldif.r[t.Ldif.ConvertedModel].from_failure(converted_values)
        return self._parse_converted_schema_item(
            target_schema,
            field_name,
            converted_values.value[0],
        )

    @staticmethod
    def _schema_write_error(item_name: str) -> Callable[[str], str]:
        """Build the canonical source-write failure mapper for one schema kind.

        Returns:
            A callable mapping a write error to its message.

        """

        def default_write_error(error: str) -> str:
            return (
                f"Failed to write {item_name} in source format: "
                f"{error or 'Unknown write error'}"
            )

        return default_write_error

    def _write_schema_source_value(
        self,
        item: p.Ldif.SchemaAttribute | p.Ldif.SchemaObjectClass,
        source_schema: p.Ldif.SchemaServer,
    ) -> p.Result[tuple[str, str, str]]:
        """Write the schema item in source format.

        Returns:
            The resulting ``p.Result[tuple[str, str, str]]``:
            (item kind, schema field name, written source value).

        """
        if isinstance(item, p.Ldif.SchemaAttribute):
            item_name = flext_ldif.c.Ldif.SchemaItemKind.ATTRIBUTE.value
            field_name = flext_ldif.c.Ldif.ATTRIBUTE_TYPES
            write_result = source_schema.write_attribute(item)
        else:
            item_name = flext_ldif.c.Ldif.SchemaItemKind.OBJECTCLASS.value
            field_name = flext_ldif.c.Ldif.OBJECT_CLASSES
            write_result = source_schema.write_objectclass(item)
        return (
            flext_ldif
            .r[str]
            .from_result(write_result)
            .map_error(self._schema_write_error(item_name))
            .map(lambda source_value: (item_name, field_name, source_value))
        )

    @staticmethod
    def _schema_bridge_entry(
        source_server: p.Ldif.ServerServer,
        field_name: str,
        source_value: str,
    ) -> p.Ldif.Entry:
        """Build the synthetic schema entry that carries one written definition.

        Returns:
            The resulting ``m.Ldif.Entry``.

        """
        source_server_type = flext_ldif.u.try_(
            lambda: flext_ldif.u.Ldif.normalize_server_type(source_server.server_type),
        ).map_or(None)
        return flext_ldif.m.Ldif.Entry.model_validate({
            "dn": flext_ldif.m.Ldif.DN(
                value="cn=schema,dc=example,dc=com", metadata={}
            ),
            "attributes": flext_ldif.m.Ldif.Attributes.model_validate({
                "attributes": {field_name: [source_value]},
                "attribute_metadata": {},
                "metadata": None,
            }),
            "metadata": flext_ldif.u.Ldif.server_metadata_for(source_server_type),
        })

    @staticmethod
    def _schema_values_from_converted(
        converted_entry_value: t.Ldif.ConvertedModel,
        field_name: str,
    ) -> p.Result[tuple[str, ...]]:
        """Extract the converted schema values from the entry intermediary.

        Returns:
            The resulting ``p.Result[tuple[str, ...]]``.

        """
        if not isinstance(converted_entry_value, flext_ldif.m.Ldif.Entry):
            return flext_ldif.r[tuple[str, ...]].fail(
                "Entry intermediary returned unexpected type: "
                f"{type(converted_entry_value).__name__}",
            )
        attributes_model = converted_entry_value.attributes
        if attributes_model is not None:
            for attr_name, values in attributes_model.attributes.items():
                if attr_name.lower() == field_name.lower():
                    return flext_ldif.r[tuple[str, ...]].ok(tuple(values))
        return flext_ldif.r[tuple[str, ...]].fail(
            f"Converted Entry does not contain {field_name}",
        )

    def _parse_converted_schema_item(
        self,
        target_schema: p.Ldif.SchemaServer,
        field_name: str,
        first_value: str,
    ) -> p.Result[t.Ldif.ConvertedModel]:
        """Parse the converted definition back into its target model.

        Returns:
            The resulting ``p.Result[t.Ldif.ConvertedModel]``.

        """
        if field_name == flext_ldif.c.Ldif.ATTRIBUTE_TYPES:
            validated = self._validate_parsed_schema(
                target_schema.parse_attribute(first_value),
                flext_ldif.m.Ldif.SchemaAttribute,
            )
        else:
            validated = self._validate_parsed_schema(
                target_schema.parse_objectclass(first_value),
                flext_ldif.m.Ldif.SchemaObjectClass,
            )
        if validated.failure:
            return flext_ldif.r[t.Ldif.ConvertedModel].from_failure(validated)
        return flext_ldif.r[t.Ldif.ConvertedModel].ok(validated.value)

    @staticmethod
    def _validate_parsed_schema[T: p.Ldif.SchemaElement](
        parse_result: p.Result[T],
        model_cls: type[T],
    ) -> p.Result[T]:
        """Re-validate a schema parse result into its model (attr / objectclass).

        Schema-model validation failures are parse-boundary failures: a
        ``c.Ldif.EXC_LDIF_PARSE`` escape from ``model_validate`` becomes an
        ``r.Fail`` carrying the message and the exception, matching the
        canonical server-parse boundary in ``servers/_base/schema_values.py``.
        Exceptions outside that tuple escape unchanged.

        Returns:
            The resulting ``p.Result[T]``.

        """
        if parse_result.failure:
            return flext_ldif.r[T].from_failure(parse_result)
        try:
            return flext_ldif.r[T].ok(model_cls.model_validate(parse_result.value))
        except flext_ldif.c.Ldif.EXC_LDIF_PARSE as exc:
            return flext_ldif.r[T].fail(str(exc), exception=exc)


__all__: list[str] = ["FlextLdifConversionSchema"]
