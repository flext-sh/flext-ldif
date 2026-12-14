"""Support-check helpers for server-to-server conversion.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Annotated

import flext_ldif
from flext_ldif import m, p, t
from flext_ldif.services import FlextLdifServer

if TYPE_CHECKING:
    from collections.abc import Callable

    from flext_ldif.servers import FlextLdifServersBase


class FlextLdifConversionSupport(FlextLdifServer):
    """Support-check helpers shared by the conversion facade.

    Owns the conversion state (``dn_registry`` / ``base_dn`` /
    ``acl_conversion``) so every mixin the
    conversion facade composes carries one identical field set; declaring the
    state on a single child mixin made the sibling bases expose incompatible
    pydantic ``model_construct`` signatures.
    """

    dn_registry: t.Port[p.Ldif.DnRegistry] = m.Field(
        default_factory=m.Ldif.DnRegistry,
        description="DN registry for tracking distinguished names during conversion",
    )
    base_dn: Annotated[
        str | None,
        m.Field(
            default=None,
            description=(
                "Migration base DN; when set, OID→OUD ACL conversion filters "
                "out-of-scope bind DNs"
            ),
        ),
    ] = None
    acl_conversion: Annotated[
        t.Port[p.Ldif.AclDirectoryConversion],
        m.Field(
            exclude=True,
            description=(
                "Directory-wide ACL conversion each converted entry applies; "
                "computed once over the whole source batch"
            ),
        ),
    ] = m.Field(default_factory=m.Ldif.AclDirectoryConversion)

    @staticmethod
    def _get_schema_from_attribute(server: p.Ldif.ServerServer) -> p.Ldif.SchemaServer:
        return server.schema_server

    def _guard_conversion[T](
        self,
        operation: str,
        convert: Callable[[], p.Result[T]],
    ) -> p.Result[T]:
        """Run one conversion step under the canonical parse-failure guard.

        Returns:
            The resulting ``p.Result[T]``.

        """
        try:
            return convert()
        except flext_ldif.c.Ldif.EXC_LDIF_PARSE as e:
            self.logger.exception(
                "Failed to convert %s model",
                operation,
                error=str(e),
            )
            return flext_ldif.r[T].fail_op(f"{operation} conversion", e)

    def _resolve_server(
        self,
        server_or_type: str
        | p.Ldif.ServerReference
        | p.Ldif.ServerServer
        | FlextLdifServersBase,
    ) -> p.Ldif.ServerServer:
        """Resolve server server instance from string type or return instance.

        Returns:
            The resulting ``p.Ldif.ServerServer``.

        Raises:
            ValueError: If Unknown server type.

        """
        if isinstance(server_or_type, str):
            server_type_str: str = server_or_type
            resolved_result = self.resolve_base_server(server_type_str)
            if resolved_result.failure:
                error_msg = (
                    f"Unknown server type: {server_or_type}: {resolved_result.error}"
                )
                raise ValueError(error_msg)
            resolved: p.Ldif.ServerServer = resolved_result.unwrap()
            return resolved
        if isinstance(server_or_type, p.Ldif.ServerServer):
            return server_or_type
        resolved_from_ref = self.resolve_base_server(server_or_type.server_type)
        if resolved_from_ref.failure:
            error_msg = (
                f"Unknown server type: {server_or_type.server_type}: "
                f"{resolved_from_ref.error}"
            )
            raise ValueError(error_msg)
        resolved_server: p.Ldif.ServerServer = resolved_from_ref.unwrap()
        return resolved_server

    def _resolve_schema_server(
        self,
        server_or_type: str
        | p.Ldif.ServerReference
        | p.Ldif.ServerServer
        | FlextLdifServersBase,
        *,
        role: str,
    ) -> p.Result[p.Ldif.SchemaServer]:
        server = self._resolve_server(server_or_type)
        try:
            schema = self._get_schema_from_attribute(server)
            return flext_ldif.r[p.Ldif.SchemaServer].ok(schema)
        except TypeError as e:
            return flext_ldif.r[p.Ldif.SchemaServer].fail(f"{role} server error: {e}")

    def resolve_supported_conversions(
        self,
        server: p.Ldif.ServerReference
        | p.Ldif.ServerServer
        | FlextLdifServersBase
        | str,
    ) -> t.MutableBoolMapping:
        """Check which data types a server supports for conversion.

        Returns:
            The resulting ``t.MutableBoolMapping``.

        """
        attribute_key = flext_ldif.c.Ldif.SchemaItemKind.ATTRIBUTE.value
        objectclass_key = flext_ldif.c.Ldif.SchemaItemKind.OBJECTCLASS.value
        support: t.MutableIntMapping = {
            attribute_key: 0,
            objectclass_key: 0,
            "acl": 0,
            "entry": 0,
        }
        concrete_server = self.resolve_base_server(
            server if isinstance(server, str) else server.server_type,
        ).map_or(None)
        if concrete_server is None:
            return {
                attribute_key: False,
                flext_ldif.c.Ldif.DictKeys.OBJECTCLASS: False,
                objectclass_key: False,
                "acl": False,
                "entry": False,
            }
        support = self._check_schema_support(concrete_server, support)
        support = self._check_acl_support(concrete_server, support)
        support = self._check_entry_support(concrete_server, support)
        return {
            attribute_key: bool(support.get(attribute_key, 0)),
            flext_ldif.c.Ldif.DictKeys.OBJECTCLASS: bool(
                support.get(objectclass_key, 0)
            ),
            objectclass_key: bool(support.get(objectclass_key, 0)),
            "acl": bool(support.get("acl", 0)),
            "entry": bool(support.get("entry", 0)),
        }

    @staticmethod
    def _check_acl_support(
        server: p.Ldif.ServerServer,
        support: t.MutableIntMapping,
    ) -> t.MutableIntMapping:
        """Check ACL support.

        Returns:
            The resulting ``t.MutableIntMapping``.

        """
        acl = server.acl_server
        test_acl_def = 'targetattr="*" (version 3.0; acl "test"; allow (read) userdn="ldap:///self";)'
        acl_result = acl.parse_server(test_acl_def)
        if acl_result.map_or(None) is not None:
            support["acl"] = 1
        return support

    @staticmethod
    def _record_schema_support(
        parse_result: p.ResultView[p.Ldif.SchemaElement],
        support_key: str,
        support: t.MutableIntMapping,
    ) -> t.MutableIntMapping:
        """Record one schema parse probe outcome into the support map.

        Returns:
            The resulting ``t.MutableIntMapping``.

        """
        if parse_result.success:
            support[support_key] = 1
        return support

    @staticmethod
    def _check_attribute_support(
        server_schema: p.Ldif.SchemaServer,
        test_attr_def: str,
        support: t.MutableIntMapping,
    ) -> t.MutableIntMapping:
        """Check attribute support for schema server.

        Returns:
            The resulting ``t.MutableIntMapping``.

        """
        return FlextLdifConversionSupport._record_schema_support(
            server_schema.parse_attribute(test_attr_def),
            flext_ldif.c.Ldif.SchemaItemKind.ATTRIBUTE.value,
            support,
        )

    @staticmethod
    def _check_entry_support(
        server: p.Ldif.ServerServer,
        support: t.MutableIntMapping,
    ) -> t.MutableIntMapping:
        """Check Entry support via the canonical entry server public surface.

        Returns:
            The resulting ``t.MutableIntMapping``.

        """
        if server.entry_server.parse_entry("cn=test,dc=example,dc=com", {}).success:
            support["entry"] = 1
        return support

    @staticmethod
    def _check_objectclass_support(
        server_schema: p.Ldif.SchemaServer,
        test_oc_def: str,
        support: t.MutableIntMapping,
    ) -> t.MutableIntMapping:
        """Check objectClass support for schema server.

        Returns:
            The resulting ``t.MutableIntMapping``.

        """
        return FlextLdifConversionSupport._record_schema_support(
            server_schema.parse_objectclass(test_oc_def),
            flext_ldif.c.Ldif.SchemaItemKind.OBJECTCLASS.value,
            support,
        )

    def _check_schema_support(
        self,
        server: p.Ldif.ServerServer,
        support: t.MutableIntMapping,
    ) -> t.MutableIntMapping:
        """Check schema (attribute and objectClass) support.

        Returns:
            The resulting ``t.MutableIntMapping``.

        """
        server_schema = self._get_schema_from_attribute(server)
        test_attr_def = (
            "( 2.16.840.1.113894.1.1.1 NAME 'orclTest' SYNTAX "
            "1.3.6.1.4.1.1466.115.121.1.15 )"
        )
        test_oc_def = (
            "( 2.16.840.1.113894.1.2.1 NAME 'orclTest' SUP top STRUCTURAL MUST cn )"
        )
        support = self._check_attribute_support(server_schema, test_attr_def, support)
        return self._check_objectclass_support(server_schema, test_oc_def, support)


__all__: list[str] = ["FlextLdifConversionSupport"]
