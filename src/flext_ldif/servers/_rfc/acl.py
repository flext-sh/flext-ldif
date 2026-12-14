"""RFC 4512 Compliant Server Servers - Base LDAP Schema/ACL/Entry Implementation.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import MutableMapping, MutableSequence
from typing import Self, cast, overload, override

import flext_ldif
from flext_ldif import p, t
from flext_ldif.servers import _base
from flext_ldif.servers._base import FlextLdifServersBaseSchemaAcl


class FlextLdifServersRfcAcl(
    FlextLdifServersBaseSchemaAcl,
):
    """LDAP ACL Server - Base Implementation."""

    @overload
    def __call__(
        self,
        *,
        server: p.Ldif.ServerRegistry | None = None,
        settings: p.Ldif.Settings | None = None,
        registry: p.Registry | None = None,
        **fields: t.JsonValue,
    ) -> Self: ...

    @overload
    def __call__(self, data: str, *, operation: str | None = None) -> p.Ldif.Acl: ...

    @overload
    def __call__(self, data: p.Ldif.Acl, *, operation: str | None = None) -> str: ...

    @overload
    def __call__(
        self,
        data: str | p.Ldif.Acl | None = None,
        *,
        operation: str | None = None,
    ) -> p.Ldif.Acl | str: ...

    def __call__(
        self,
        data: t.JsonValue | p.Ldif.Acl | None = None,
        operation: t.JsonValue | None = None,
        server: p.Ldif.ServerRegistry | None = None,
        settings: p.Ldif.Settings | None = None,
        registry: p.Registry | None = None,
        **fields: t.JsonValue,
    ) -> Self | p.Ldif.Acl | str:
        """Polymorphic callable interface for parse and write operations.

        When neither server nor settings is supplied, parses ACL text or
        serializes an ACL model according to the given data and operation.

        Args:
            data: ACL text to parse or ACL model to serialize.
            operation: Explicit operation name; inferred from data when None.
            server: Optional server registry for the configured builder path.
            settings: Optional settings for the configured builder path.
            registry: Explicit registry for the configured builder path.
            **fields: Additional processor fields.

        Returns:
            A configured processor, the parsed ACL, or the serialized text.

        """
        if registry is not None:
            return self.configure_runtime(
                server=server, settings=settings, registry=registry, **fields
            )
        processor_fields: MutableMapping[str, t.JsonValue | p.Ldif.Acl | None] = dict(
            fields
        )
        processor_fields["data"] = data
        processor_fields[flext_ldif.c.ContextScope.OPERATION] = operation
        configured = _base.FlextLdifServerMethods.dispatch_builder(
            super().__call__,
            processor_fields,
            frozenset({"data", flext_ldif.c.ContextScope.OPERATION}),
            server,
            settings,
        )
        if configured is not None:
            return cast("Self", configured)
        data_raw = processor_fields.get("data")
        narrowed_data = (
            data_raw
            if isinstance(data_raw, (str, flext_ldif.m.Ldif.Acl)) or data_raw is None
            else None
        )
        operation_raw = processor_fields.get(flext_ldif.c.ContextScope.OPERATION)
        # Why: c.ContextScope.OPERATION never actually carries an Acl value (only "data"
        # does); narrow the dict-value union before _narrow_operation, which
        # accepts t.JsonValue | None and does not accept m.Ldif.Acl.
        narrowed_operation = self._narrow_operation(
            None if isinstance(operation_raw, p.Ldif.Acl) else operation_raw,
        )
        result = self.execute(data=narrowed_data, operation=narrowed_operation)
        if isinstance(result.value, str):
            return result.value
        acl: p.Ldif.Acl = flext_ldif.m.Ldif.Acl.model_validate(result.value)
        return acl

    @override
    def resolve_acl_attributes(self) -> MutableSequence[str]:
        """Return the RFC ACL attribute names.

        Returns:
            The RFC-defined ACL attribute names.

        """
        return list(flext_ldif.c.Ldif.RFC_ACL_ATTRIBUTES)

    @override
    def can_handle_acl(self, acl_line: str | p.Ldif.Acl) -> bool:
        """Accept any ACL definition in RFC form.

        Args:
            acl_line: Raw ACL line text or a parsed ACL.

        Returns:
            True; the RFC server handles every ACL definition.

        """
        del acl_line
        return True

    @override
    def can_handle_attribute(self, attribute: p.Ldif.SchemaAttribute) -> bool:
        """Decline schema attribute handling for the ACL server.

        Args:
            attribute: Attribute to check.

        Returns:
            False; schema attributes belong to the schema server.

        """
        del attribute
        return False

    @override
    def can_handle_objectclass(self, objectclass: p.Ldif.SchemaObjectClass) -> bool:
        """Decline objectClass handling for the ACL server.

        Args:
            objectclass: ObjectClass to check.

        Returns:
            False; objectClasses belong to the schema server.

        """
        del objectclass
        return False

    @staticmethod
    def _denormalize_permission(
        permission: str,
        _feature_id: str | None,
        _metadata: t.MutableJsonMapping,
    ) -> str:
        """Return the RFC permission unchanged.

        Args:
            permission: RFC permission name.
            _feature_id: Unused feature identifier.
            _metadata: Unused metadata extensions.

        Returns:
            The permission name in RFC form.

        """
        del _feature_id, _metadata
        return permission

    @override
    def _get_feature_fallback(self, _feature_id: str) -> str | None:
        """Return the RFC fallback value for an unsupported vendor feature.

        Args:
            _feature_id: Identifier of the unsupported feature.

        Returns:
            None; the RFC server provides no vendor feature fallback.

        """
        del _feature_id
        return None

    @staticmethod
    def _normalize_permission(
        permission: str,
        _metadata: t.MutableJsonMapping,
    ) -> tuple[str, str | None]:
        """Normalize a server-specific permission to RFC standard.

        Args:
            permission: Permission name in server-specific form.
            _metadata: Unused metadata extensions.

        Returns:
            Pair of the RFC permission name and its optional feature id.

        """
        del _metadata
        return (permission, None)

    @override
    def _parse_acl(self, acl_line: str) -> p.Result[p.Ldif.Acl]:
        """Parse an RFC-compliant ACL line.

        Wraps the raw line in an ACL model that preserves the original text.

        Args:
            acl_line: Raw ACL line text.

        Returns:
            Result carrying the parsed ACL, or a failure.

        """
        if not acl_line or not acl_line.strip():
            return flext_ldif.r[p.Ldif.Acl].fail("ACL line must be a non-empty string.")
        server_type_str = self._get_server_type()
        server_type_value = flext_ldif.u.Ldif.normalize_server_type(server_type_str)
        # mro-wgwh.5 (agent: kimi-coder) — model_construct bypass removed: plain
        # mapping validated by the ServerMetadata boundary.
        acl_model = flext_ldif.m.Ldif.Acl(
            raw_acl=acl_line,
            server_type=server_type_value,
            metadata=flext_ldif.m.Ldif.ServerMetadata(
                server_type=server_type_value,
                extensions={"original_format": acl_line},
            ),
        )
        return flext_ldif.r[p.Ldif.Acl].ok(acl_model)

    @staticmethod
    def _preserve_unsupported_feature(
        feature_id: str,
        original_value: str,
        metadata: t.MutableJsonMapping,
    ) -> None:
        """Preserve unsupported feature in metadata for round-trip."""
        base_key = "unsupported_feature"
        metadata[f"{base_key}_{feature_id}"] = original_value

    @override
    def _supports_feature(self, _feature_id: str) -> bool:
        """Report whether a vendor feature is supported.

        Args:
            _feature_id: Identifier of the feature to check.

        Returns:
            False; the RFC server supports no vendor-specific features.

        """
        del _feature_id
        return False

    @override
    def _write_acl(self, acl_data: p.Ldif.Acl) -> p.Result[str]:
        """Write an ACL to RFC-compliant string format.

        Emits the preserved raw line when present, otherwise a bare
        attribute-name line.

        Args:
            acl_data: ACL to serialize.

        Returns:
            Result carrying the ACL text, or a failure.

        """
        if acl_data.raw_acl and acl_data.raw_acl.strip():
            return flext_ldif.r[str].ok(acl_data.raw_acl)
        if acl_data.name and flext_ldif.u.string_non_empty(acl_data.name):
            return flext_ldif.r[str].ok(f"{acl_data.name}:")
        return flext_ldif.r[str].fail("ACL has no raw_acl or name to write")


__all__: list[str] = ["FlextLdifServersRfcAcl"]
