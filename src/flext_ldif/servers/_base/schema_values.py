"""Base schema server — schema payload and operation coercion helpers.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

import flext_ldif
from flext_ldif import p
from flext_ldif.servers import _base

if TYPE_CHECKING:
    from flext_ldif import t


class FlextLdifServersBaseSchemaValues:
    """Coerce raw schema payloads and operation tokens to canonical values."""

    @staticmethod
    def _coerce_schema_data(
        value: str
        | t.JsonValue
        | p.Ldif.SchemaAttribute
        | p.Ldif.SchemaObjectClass
        | None,
    ) -> str | p.Ldif.SchemaAttribute | p.Ldif.SchemaObjectClass | None:
        """Coerce raw execute payload to the concrete schema payload union.

        Returns:
            The resulting ``str | m.Ldif.SchemaAttribute | m.Ldif.SchemaObjectClass |
                None``.

        Raises:
            TypeError: If Schema validation failed.

        """
        if value is None:
            return None
        if isinstance(value, str):
            return value
        try:
            attribute: p.Ldif.SchemaAttribute = (
                flext_ldif.m.Ldif.SchemaAttribute.model_validate(
                    value,
                )
            )
        except (
            flext_ldif.c.ValidationError,
            ValueError,
            KeyError,
            AttributeError,
            struct.error,
        ) as exc:
            msg = f"Schema validation failed: {exc}"
            raise TypeError(msg) from exc
        else:
            return attribute

    @staticmethod
    def _coerce_operation(value: t.Ldif.Scalar | None) -> str | None:
        """Coerce raw operation token to a supported schema operation.

        Returns:
            The resulting ``str | None``.

        """
        if isinstance(value, str) and value in {"parse", "write"}:
            return value
        return None

    @staticmethod
    def _detect_schema_type(definition: str) -> str:
        """Resolve schema type from definition using the shared schema utility.

        Returns:
            The resulting ``str``.

        """
        detect_method = getattr(flext_ldif.u.Ldif, "detect_schema_type", None)
        if detect_method is not None and callable(detect_method):
            detected_type = detect_method(definition)
            if isinstance(detected_type, str):
                return detected_type
        default_schema_type: str = flext_ldif.c.Ldif.SchemaItemKind.ATTRIBUTE.value
        return default_schema_type

    def _is_objectclass_schema_type(self, definition: str) -> bool:
        """Return whether the schema definition is an objectClass payload."""
        objectclass_schema_type: str = (
            flext_ldif.c.Ldif.SchemaItemKind.OBJECTCLASS.value
        )
        return self._detect_schema_type(definition) == objectclass_schema_type

    @staticmethod
    def _coerce_attribute_model(
        value: t.JsonValue | t.Ldif.SchemaConversionValue,
    ) -> p.Result[p.Ldif.SchemaAttribute]:
        """Coerce raw value to a schema attribute model, propagating failures.

        Returns:
            The resulting ``p.Result[p.Ldif.SchemaAttribute]``.

        """
        try:
            attribute: p.Ldif.SchemaAttribute = (
                flext_ldif.m.Ldif.SchemaAttribute.model_validate(
                    value,
                )
            )
        except flext_ldif.c.Ldif.EXC_LDIF_PARSE as exc:
            return flext_ldif.r[p.Ldif.SchemaAttribute].fail(str(exc), exception=exc)
        return flext_ldif.r[p.Ldif.SchemaAttribute].ok(attribute)

    @staticmethod
    def _coerce_objectclass_model(
        value: t.JsonValue | t.Ldif.SchemaConversionValue,
    ) -> p.Result[p.Ldif.SchemaObjectClass]:
        """Coerce raw value to a schema objectClass model, propagating failures.

        Returns:
            The resulting ``p.Result[p.Ldif.SchemaObjectClass]``.

        """
        try:
            objectclass: p.Ldif.SchemaObjectClass = (
                flext_ldif.m.Ldif.SchemaObjectClass.model_validate(value)
            )
        except flext_ldif.c.Ldif.EXC_LDIF_PARSE as exc:
            return flext_ldif.r[p.Ldif.SchemaObjectClass].fail(str(exc), exception=exc)
        return flext_ldif.r[p.Ldif.SchemaObjectClass].ok(objectclass)

    def _resolve_data(
        self,
        data: str | p.Ldif.SchemaAttribute | p.Ldif.SchemaObjectClass | None,
        kwargs: t.JsonMapping,
    ) -> str | p.Ldif.SchemaAttribute | p.Ldif.SchemaObjectClass | None:
        """Resolve schema payload from parameter or kwargs.

        Returns:
            The resulting ``str | m.Ldif.SchemaAttribute | m.Ldif.SchemaObjectClass |
                None``.

        """
        if data is not None:
            return data
        return self._coerce_schema_data(kwargs.get("data"))

    def _resolve_operation(
        self,
        operation: str | None,
        kwargs: t.JsonMapping,
    ) -> str | None:
        """Resolve schema operation from parameter or kwargs.

        Returns:
            The resulting ``str | None``.

        """
        if operation is not None:
            return self._coerce_operation(operation)
        return _base.FlextLdifServerMethods.parse_operation_kwarg(kwargs).unwrap()


__all__: list[str] = ["FlextLdifServersBaseSchemaValues"]
