"""Higher-level LDIF entry-processing contracts.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING, ClassVar, Protocol, runtime_checkable

from flext_cli import p, t

if TYPE_CHECKING:
    from collections.abc import MutableMapping, MutableSequence, Sequence


if TYPE_CHECKING:
    from flext_ldif import m
    from flext_ldif._protocols import (
        FlextLdifProtocolsAclConvert,
        FlextLdifProtocolsBase,
        FlextLdifProtocolsCollections,
        FlextLdifProtocolsDomainAcl,
        FlextLdifProtocolsDomainEntry,
        FlextLdifProtocolsDomainSchema,
        FlextLdifProtocolsResults,
    )
    from flext_ldif._protocols._settings import (
        FlextLdifProtocolsSettingsMigrate,
        FlextLdifProtocolsSettingsRules,
    )


class FlextLdifProtocolsDomain:
    """Service-level LDIF contracts and server capabilities."""

    @runtime_checkable
    class ServerServer(p.BaseModel, Protocol):
        """Structured server contract used by services and tests."""

        server_type: ClassVar[str]
        priority: ClassVar[int]

        @property
        def server_constants(self) -> type[FlextLdifProtocolsBase.ServerConstants]: ...

        @property
        def schema_server(self) -> FlextLdifProtocolsDomain.SchemaServer: ...

        @property
        def acl_server(self) -> FlextLdifProtocolsDomain.AclServer: ...

        @property
        def entry_server(self) -> FlextLdifProtocolsDomain.EntryServer: ...

        def parse_ldif(
            self, value: str
        ) -> p.Result[FlextLdifProtocolsResults.ParseResponse]: ...

        def write(
            self,
            entries: MutableSequence[FlextLdifProtocolsDomainEntry.Entry],
            write_options: FlextLdifProtocolsSettingsMigrate.WriteFormatOptions
            | None = None,
        ) -> p.Result[str]: ...

    @runtime_checkable
    class SchemaServer(Protocol):
        """Public schema parsing and serialization contract."""

        def parse_server(
            self, value: str
        ) -> p.Result[
            FlextLdifProtocolsDomainSchema.SchemaAttribute | m.Ldif.SchemaObjectClass
        ]: ...

        def parse_input(
            self, schema_text: str
        ) -> p.Result[
            FlextLdifProtocolsDomainSchema.SchemaAttribute | m.Ldif.SchemaObjectClass
        ]: ...

        def parse_attribute(
            self, definition: str
        ) -> p.Result[FlextLdifProtocolsDomainSchema.SchemaAttribute]: ...

        def parse_objectclass(
            self, definition: str
        ) -> p.Result[FlextLdifProtocolsDomainSchema.SchemaObjectClass]: ...

        def can_handle_attribute(self, attr_definition: str) -> bool: ...

        def can_handle_objectclass(self, oc_definition: str) -> bool: ...

        def write(
            self,
            model: FlextLdifProtocolsDomainSchema.SchemaAttribute
            | m.Ldif.SchemaObjectClass,
        ) -> p.Result[str]: ...

        def write_attribute(
            self, attr_data: FlextLdifProtocolsDomainSchema.SchemaAttribute
        ) -> p.Result[str]: ...

        def write_objectclass(
            self, oc_data: FlextLdifProtocolsDomainSchema.SchemaObjectClass
        ) -> p.Result[str]: ...

    @runtime_checkable
    class AclServer(Protocol):
        """ACL parsing, serialization, and attribute discovery contract."""

        def resolve_acl_attributes(self) -> MutableSequence[str]: ...

        def matches_acl_attribute(self, attribute_name: str) -> bool: ...

        def parse_server(
            self, value: str
        ) -> p.Result[FlextLdifProtocolsDomainAcl.Acl]: ...

        def can_handle_acl(self, acl_line: str | m.Ldif.Acl) -> bool: ...

        def write(self, acl_data: FlextLdifProtocolsDomainAcl.Acl) -> p.Result[str]: ...

        def convert_directory_acls(
            self,
            entries: Sequence[FlextLdifProtocolsDomainEntry.Entry],
            *,
            target_server_type: str,
            suffix: str,
        ) -> p.Result[FlextLdifProtocolsAclConvert.AclDirectoryConversion]:
            """Convert the ACLs of a whole source directory for one target.

            A dialect pair without a directory conversion returns an empty
            conversion; malformed input surfaces as ``r.fail``.
            """
            ...

    @runtime_checkable
    class EntryServer(Protocol):
        """Entry parsing and serialization capability, not a dialect registry."""

        def parse_server(
            self, value: str
        ) -> p.Result[MutableSequence[FlextLdifProtocolsDomainEntry.Entry]]: ...

        def parse_input(
            self, ldif_text: str
        ) -> MutableSequence[FlextLdifProtocolsDomainEntry.Entry] | None: ...

        def can_handle(
            self, entry_dn: str, attributes: t.MutableStrSequenceMapping
        ) -> bool: ...

        def parse_entry(
            self, entry_dn: str, entry_attrs: t.MutableStrSequenceMapping
        ) -> p.Result[FlextLdifProtocolsDomainEntry.Entry]: ...

        def write(
            self,
            entry_data: FlextLdifProtocolsDomainEntry.Entry
            | MutableSequence[FlextLdifProtocolsDomainEntry.Entry],
            write_options: FlextLdifProtocolsSettingsMigrate.WriteFormatOptions
            | None = None,
        ) -> p.Result[str]: ...

    @runtime_checkable
    class CategorizationService(Protocol):
        """Protocol for LDIF entry categorization services."""

        def categorize_entries(
            self,
            entries: MutableSequence[FlextLdifProtocolsDomainEntry.Entry],
        ) -> p.Result[FlextLdifProtocolsCollections.FlexibleCategories]: ...

        def categorize_entry(
            self,
            entry: FlextLdifProtocolsDomainEntry.Entry,
            rules: FlextLdifProtocolsSettingsRules.CategoryRules
            | MutableMapping[str, str | MutableSequence[str] | None]
            | t.MutableJsonMapping
            | None = None,
            server_type: str | None = None,
        ) -> tuple[str, str | None]: ...

        def filter_by_base_dn(
            self,
            categories: FlextLdifProtocolsCollections.FlexibleCategories,
        ) -> FlextLdifProtocolsCollections.FlexibleCategories: ...

        def validate_dns(
            self,
            entries: MutableSequence[FlextLdifProtocolsDomainEntry.Entry]
            | m.Ldif.ParseResponse,
        ) -> p.Result[MutableSequence[FlextLdifProtocolsDomainEntry.Entry]]: ...

        def filter_schema_by_oids(
            self,
            schema_entries: MutableSequence[FlextLdifProtocolsDomainEntry.Entry],
        ) -> p.Result[MutableSequence[FlextLdifProtocolsDomainEntry.Entry]]: ...

    @runtime_checkable
    class EntryStep(Protocol):
        """Callable step contract for entry-processing pipelines."""

        def __call__(
            self, item: FlextLdifProtocolsDomainEntry.Entry
        ) -> p.Result[FlextLdifProtocolsDomainEntry.Entry]:
            """Transform one entry and return the canonical result container."""
            ...


__all__: list[str] = ["FlextLdifProtocolsDomain"]
