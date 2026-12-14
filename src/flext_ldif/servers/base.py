"""Base Server Classes for LDIF/LDAP Server Extensions.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import MutableMapping, MutableSequence
from typing import ClassVar, Self, cast, overload, override

import flext_ldif
from flext_ldif import c, m, p, s, t
from flext_ldif.servers import _base
from flext_ldif.servers._base import (
    FlextLdifServersBaseEntry,
    FlextLdifServersBaseExecuteParams,
    FlextLdifServersBaseIo,
    FlextLdifServersBaseMro,
    FlextLdifServersBaseSchema,
    FlextLdifServersBaseSchemaAcl,
)


class FlextLdifServersBase(
    FlextLdifServersBaseMro,
    FlextLdifServersBaseExecuteParams,
    FlextLdifServersBaseIo,
    s[p.Ldif.Entry],
):
    """Base class for LDIF/LDAP server servers built on `s`."""

    model_config: ClassVar[t.ConfigDict] = m.ConfigDict(
        arbitrary_types_allowed=True,
        extra="forbid",
    )
    server_type: ClassVar[str] = c.Ldif.UNKNOWN_VALUE
    priority: ClassVar[int] = 0
    Constants: ClassVar[type[p.Ldif.ServerConstants]]

    def __init__(
        self,
        *,
        runtime_settings: p.Ldif.Settings | None = None,
        settings_type: p.SettingsType | None = None,
        settings_overrides: t.JsonMapping | None = None,
        initial_context: p.Context | None = None,
        **kwargs: t.JsonValue | p.Registry | p.Ldif.Settings,
    ) -> None:
        """Initialize base server and its nested servers."""
        self.__pydantic_validator__.validate_python(
            {
                **kwargs,
                "runtime_settings": runtime_settings,
                "settings_type": settings_type,
                "settings_overrides": settings_overrides,
                "initial_context": initial_context,
            },
            self_instance=self,
        )
        binding = {"server_type": self.server_type, "parent_server": self}
        self._schema_server = self.Schema().model_copy(update=binding)
        self._acl_server = self.Acl().model_copy(update=binding)
        self._entry_server = self.Entry(acl_server=self._acl_server).model_copy(
            update=binding
        )

    def __init_subclass__(cls, **kwargs: str | float | bool | None) -> None:
        """Initialize subclass with server_type and priority from Constants.

        Raises:
            AttributeError: If ``constants_class is None``; or if ``server_type_value is
                None``; or if ``priority_value is None``.

        """
        del kwargs
        super().__init_subclass__()
        constants_class = getattr(cls, "Constants", None)
        if constants_class is None:
            msg = f"{cls.__name__} must define a Constants nested class"
            raise AttributeError(msg)
        server_type_value = getattr(constants_class, "SERVER_TYPE", None)
        if server_type_value is None:
            msg = f"{cls.__name__}.Constants must define SERVER_TYPE"
            raise AttributeError(msg)
        server_type_text = str(server_type_value)
        priority_value = getattr(constants_class, "PRIORITY", None)
        if priority_value is None:
            msg = f"{cls.__name__}.Constants must define PRIORITY"
            raise AttributeError(msg)
        priority_number = int(priority_value)
        type.__setattr__(cls, "server_type", server_type_text)
        type.__setattr__(cls, "priority", priority_number)

    @property
    def server_constants(self) -> type[p.Ldif.ServerConstants]:
        """The dialect's original constants namespace, exposed read-only."""
        return self.Constants

    @property
    def acl(self) -> FlextLdifServersBaseSchemaAcl:
        """Access to nested acl server instance."""
        acl_server: FlextLdifServersBaseSchemaAcl = self._acl_server
        return acl_server

    @property
    def acl_server(self) -> p.Ldif.AclServer:
        """Access to nested acl server instance (alias for acl)."""
        acl_server: FlextLdifServersBaseSchemaAcl = self._acl_server
        return acl_server

    @property
    def entry(self) -> FlextLdifServersBaseEntry:
        """Access to nested entry server instance."""
        entry_server: FlextLdifServersBaseEntry = self._entry_server
        return entry_server

    @property
    def entry_server(self) -> p.Ldif.EntryServer:
        """Access to nested entry server instance (alias for entry)."""
        entry_server: FlextLdifServersBaseEntry = self._entry_server
        return entry_server

    @property
    def schema_server(self) -> FlextLdifServersBaseSchema:
        """Access to nested schema server instance (alias for schema)."""
        schema_server: FlextLdifServersBaseSchema = self._schema_server
        return schema_server

    def resolve_schema_server(self) -> FlextLdifServersBaseSchema:
        """Get schema server instance.

        Returns:
            The resulting ``p.Ldif.SchemaServer``.

        """
        return self.schema_server

    @overload
    def __call__(
        self,
        *,
        server: p.Ldif.ServerRegistry | None = None,
        settings: p.Ldif.Settings | None = None,
        registry: p.Registry | None = None,
    ) -> Self: ...

    @overload
    def __call__(
        self,
        ldif_text: str | None = None,
        entries: MutableSequence[p.Ldif.Entry] | None = None,
        operation: str | None = None,
    ) -> p.Ldif.Entry | str: ...

    @overload
    def __call__(
        self,
        *args: str | MutableSequence[p.Ldif.Entry] | None,
        server: p.Ldif.ServerRegistry | None = None,
        settings: p.Ldif.Settings | None = None,
        registry: p.Registry | None = None,
        **fields: t.JsonValue | MutableSequence[p.Ldif.Entry],
    ) -> Self | p.Ldif.Entry | str: ...

    def __call__(
        self,
        *args: str | MutableSequence[p.Ldif.Entry] | None,
        server: p.Ldif.ServerRegistry | None = None,
        settings: p.Ldif.Settings | None = None,
        registry: p.Registry | None = None,
        **fields: t.JsonValue | MutableSequence[p.Ldif.Entry],
    ) -> Self | p.Ldif.Entry | str:
        """Callable interface - use as processor.

        Returns:
            The resulting ``Self | m.Ldif.Entry | str``.

        Raises:
            ValueError: If both server and registry dependencies are supplied.

        """
        if registry is not None:
            if server is not None:
                message = "Provide one explicit registry dependency"
                raise ValueError(message)
            return type(self).model_validate({
                **fields,
                "registry": registry,
                "runtime_settings": self.settings if settings is None else settings,
            })
        configured = _base.FlextLdifServerMethods.dispatch_builder(
            super().__call__,
            fields,
            frozenset({"ldif_text", "entries", c.ContextScope.OPERATION}),
            server,
            settings,
        )
        if configured is not None:
            return cast("Self", configured)
        execute_kwargs: MutableMapping[
            str,
            str | int | bool | MutableSequence[p.Ldif.Entry],
        ] = {}
        ldif_text_raw = fields.get("ldif_text")
        if ldif_text_raw is not None:
            validated_ldif_text: str = flext_ldif.u.str_adapter().validate_python(
                ldif_text_raw
            )
            execute_kwargs["ldif_text"] = validated_ldif_text
        entries_raw = fields.get("entries")
        if entries_raw is not None:
            validated_entries: MutableSequence[p.Ldif.Entry] = (
                flext_ldif.u.Ldif.as_entries(
                    entries_raw,
                )
            )
            execute_kwargs["entries"] = validated_entries
        operation_raw = fields.get(c.ContextScope.OPERATION)
        if operation_raw is not None:
            validated_operation: str = flext_ldif.u.str_adapter().validate_python(
                operation_raw
            )
            execute_kwargs[c.ContextScope.OPERATION] = validated_operation
        self._absorb_positional_args(args, execute_kwargs)
        ldif_text, entries, operation = self._extract_execute_params(execute_kwargs)
        result = self.execute(ldif_text=ldif_text, entries=entries, operation=operation)
        as_entry: p.Ldif.Entry = flext_ldif.u.Ldif.as_entry(result.unwrap())
        return as_entry

    @staticmethod
    def _absorb_positional_args(
        args: tuple[str | MutableSequence[p.Ldif.Entry] | None, ...],
        execute_kwargs: MutableMapping[
            str,
            str | int | bool | MutableSequence[p.Ldif.Entry],
        ],
    ) -> None:
        """Absorb up to three positional arguments into the execute kwargs."""
        for index, value in enumerate(args[:3]):
            match index:
                case 0 if "ldif_text" not in execute_kwargs and isinstance(value, str):
                    execute_kwargs["ldif_text"] = value
                case 0 if "entries" not in execute_kwargs and value is not None:
                    execute_kwargs["entries"] = flext_ldif.u.Ldif.as_entries(value)
                case 1 if "entries" not in execute_kwargs and value is not None:
                    execute_kwargs["entries"] = flext_ldif.u.Ldif.as_entries(value)
                case 2 if c.ContextScope.OPERATION not in execute_kwargs and isinstance(
                    value, str
                ):
                    execute_kwargs[c.ContextScope.OPERATION] = value
                case _:
                    continue

    @override
    def execute(
        self,
        *,
        ldif_text: str | None = None,
        entries: MutableSequence[p.Ldif.Entry] | None = None,
        operation: str | None = None,
    ) -> p.Result[p.Ldif.Entry]:
        """Execute server operation with auto-detection.

        Returns:
            The resulting ``p.Result[p.Ldif.Entry]``.

        """
        result: p.Result[p.Ldif.Entry]
        if operation == "parse":
            if ldif_text is None:
                result = flext_ldif.r[p.Ldif.Entry].fail(
                    "Parse operation requires ldif_text"
                )
            else:
                result = self._execute_parse(ldif_text)
        elif operation == "write":
            if not entries:
                result = flext_ldif.r[p.Ldif.Entry].fail(
                    "Write operation requires entries"
                )
            else:
                result = flext_ldif.r[p.Ldif.Entry].ok(entries[0])
        elif ldif_text is not None:
            result = self._execute_parse(ldif_text)
        elif entries:
            first_entry = entries[0]
            result = flext_ldif.r[p.Ldif.Entry].ok(first_entry)
        else:
            result = flext_ldif.r[p.Ldif.Entry].fail("No valid parameters")
        return result

    Acl: ClassVar[type[FlextLdifServersBaseSchemaAcl]]
    Entry: ClassVar[type[FlextLdifServersBaseEntry]]
    Schema: ClassVar[type[FlextLdifServersBaseSchema]]


__all__: list[str] = ["FlextLdifServersBase", "FlextLdifServersBaseSchema"]
