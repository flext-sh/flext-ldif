"""Public LDIF client and settings contracts.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, Protocol, runtime_checkable

from flext_cli import p, t

from flext_ldif import c
from flext_ldif._protocols import (
    FlextLdifProtocolsBase,
    FlextLdifProtocolsDomainEntry,
    FlextLdifProtocolsResults,
)

if TYPE_CHECKING:
    from collections.abc import MutableSequence
    from typing import Self


if TYPE_CHECKING:
    from os import PathLike
    from pathlib import Path

    from flext_ldif import m
    from flext_ldif._protocols import (
        FlextLdifProtocolsDomainAcl,
        FlextLdifProtocolsProcessing,
    )
    from flext_ldif._protocols._settings import (
        FlextLdifProtocolsSettingsMigrate,
        FlextLdifProtocolsSettingsProcessing,
    )


class FlextLdifProtocolsClient:
    """Client-facing contracts composed above base and domain declarations."""

    @runtime_checkable
    class ProcessingPipeline(
        p.Service[Sequence[FlextLdifProtocolsDomainEntry.Entry]], Protocol
    ):
        """Runtime-bound entry transformations and their declared configuration."""

        registry: t.Port[p.Registry]

        @property
        def transform_config(
            self,
        ) -> FlextLdifProtocolsSettingsProcessing.TransformConfig | None: ...

        @property
        def entries_input(
            self,
        ) -> Sequence[FlextLdifProtocolsDomainEntry.Entry] | None: ...

        @classmethod
        def for_servers(
            cls,
            *,
            registry: p.Registry,
            runtime_settings: FlextLdifProtocolsBase.Settings | None = None,
            source_server: str | c.Ldif.ServerTypes,
            target_server: str | c.Ldif.ServerTypes,
            base_dn: str = "",
        ) -> Self:
            """Construct a pipeline using the supplied registry and dialects."""
            ...

    @runtime_checkable
    class MigrationPipeline(
        p.Service[FlextLdifProtocolsResults.MigrationPipelineResult], Protocol
    ):
        """Runtime-bound migration operations and their declared configuration."""

        registry: t.Port[p.Registry]
        input_dir: Path | None
        output_dir: Path | None
        output_filename: str | None
        source_server_type: c.Ldif.ServerTypes
        target_server_type: c.Ldif.ServerTypes
        base_dn: str

        def migrate_entries(
            self, entries: Sequence[FlextLdifProtocolsDomainEntry.Entry]
        ) -> p.Result[Sequence[FlextLdifProtocolsDomainEntry.Entry]]:
            """Migrate the supplied entries through the bound registry."""
            ...

        def migrate_file(
            self,
            input_file: PathLike[str],
            output_file: PathLike[str] | None = None,
        ) -> p.Result[FlextLdifProtocolsResults.MigrationPipelineResult]:
            """Read, migrate and write one file through the public service."""
            ...

    @runtime_checkable
    class Client(
        FlextLdifProtocolsBase.ValidationService,
        FlextLdifProtocolsBase.ServerDetectionService,
        FlextLdifProtocolsBase.ServerResolutionService,
        Protocol,
    ):
        """Public contract for the composed LDIF facade.

        ``ServerResolutionService`` has a single owner in
        ``FlextLdifProtocolsBase`` and is composed unchanged.
        """

        @property
        def settings(self) -> FlextLdifProtocolsBase.Settings:
            """The validated runtime settings carried by the facade."""
            ...

        def migrate(
            self,
            input_dir: Path | None = None,
            output_dir: Path | None = None,
            source_server: str = c.Ldif.ServerTypes.RFC.value,
            target_server: str = c.Ldif.ServerTypes.RFC.value,
            options: FlextLdifProtocolsBase.MigrationOutputOptions | None = None,
        ) -> p.Result[FlextLdifProtocolsResults.MigrationPipelineResult]:
            """Run the public LDIF migration pipeline."""
            ...

        def parse_ldif(
            self,
            value: str | PathLike[str],
            *,
            server_type: str | None = None,
        ) -> p.Result[FlextLdifProtocolsResults.ParseResponse]:
            """Parse LDIF content from text or a file path."""
            ...

        def parse_ldif_file(
            self,
            path: PathLike[str],
            server_type: str | None = None,
            encoding: str = "utf-8",
        ) -> p.Result[FlextLdifProtocolsResults.ParseResponse]:
            """Parse LDIF content from a file path."""
            ...

        def parse_string(
            self,
            content: str,
            server_type: str | None = None,
        ) -> p.Result[FlextLdifProtocolsResults.ParseResponse]:
            """Parse LDIF content from a raw string."""
            ...

        def write(
            self,
            entries: Sequence[FlextLdifProtocolsDomainEntry.Entry]
            | m.Ldif.ParseResponse,
            *,
            server_type: str | None = None,
            format_options: FlextLdifProtocolsSettingsMigrate.WriteFormatOptions
            | None = None,
        ) -> p.Result[FlextLdifProtocolsResults.WriteResponse]:
            """Write canonical LDIF entries to a response."""
            ...

        def write_ldif_file(
            self,
            entries: Sequence[FlextLdifProtocolsDomainEntry.Entry]
            | m.Ldif.ParseResponse,
            path: PathLike[str],
            *,
            server_type: str | None = None,
            format_options: FlextLdifProtocolsSettingsMigrate.WriteFormatOptions
            | None = None,
        ) -> p.Result[FlextLdifProtocolsResults.WriteResponse]:
            """Write canonical LDIF entries to a file."""
            ...

        def write_to_string(
            self,
            entries: Sequence[FlextLdifProtocolsDomainEntry.Entry]
            | m.Ldif.ParseResponse,
            server_type: str | None = None,
            format_options: FlextLdifProtocolsSettingsMigrate.WriteFormatOptions
            | None = None,
        ) -> p.Result[str]:
            """Write canonical LDIF entries to text."""
            ...

        def validate_entries(
            self,
            entries: Sequence[FlextLdifProtocolsDomainEntry.Entry]
            | FlextLdifProtocolsResults.ParseResponse,
            validation_service: FlextLdifProtocolsBase.ValidationService | None = None,
        ) -> p.Result[FlextLdifProtocolsResults.ValidationResult]:
            """Validate a canonical entry batch."""
            ...

        def service_check(self) -> p.Result[FlextLdifProtocolsResults.AclResponse]:
            """Run the public ACL service wiring check."""
            ...

        def parse_acl_string(
            self,
            acl_string: str,
            server_type: str,
        ) -> p.Result[FlextLdifProtocolsDomainAcl.Acl]:
            """Parse one ACL string."""
            ...

        def extract_acls_from_entry(
            self,
            entry: FlextLdifProtocolsDomainEntry.Entry,
            server_type: str,
        ) -> p.Result[FlextLdifProtocolsResults.AclResponse]:
            """Extract ACLs from one canonical entry."""
            ...

        @staticmethod
        def evaluate_acl_context(
            acls: Sequence[FlextLdifProtocolsDomainAcl.Acl],
            required_permissions: FlextLdifProtocolsDomainAcl.AclPermissions
            | t.MutableBoolMapping,
        ) -> p.Result[FlextLdifProtocolsResults.AclEvaluationResult]:
            """Evaluate ACLs against the required permissions."""
            ...

        def process_entries(
            self,
            entries: Sequence[FlextLdifProtocolsDomainEntry.Entry],
            options: FlextLdifProtocolsProcessing.ProcessEntriesOptions | None = None,
            **kwargs: t.JsonValue,
        ) -> p.Result[Sequence[FlextLdifProtocolsProcessing.ProcessingResult]]:
            """Process entries through the public facade."""
            ...

        def calculate_for_entries(
            self,
            entries: Sequence[FlextLdifProtocolsDomainEntry.Entry]
            | FlextLdifProtocolsResults.ParseResponse,
        ) -> p.Result[FlextLdifProtocolsResults.EntriesStatistics]:
            """Calculate aggregate entry statistics."""
            ...

    @runtime_checkable
    class LdifClient(
        FlextLdifProtocolsBase.ValidationService,
        FlextLdifProtocolsBase.ServerDetectionService,
        FlextLdifProtocolsBase.ServerResolutionService,
        Protocol,
    ):
        """Protocol for LDIF clients that support CRUD operations."""

        @property
        def settings(self) -> FlextLdifProtocolsBase.Settings:
            """Expose the typed LDIF settings carried by the public facade."""
            ...

        @staticmethod
        def filter_entry_attributes(
            entry: FlextLdifProtocolsDomainEntry.Entry,
            forbidden_attrs: Sequence[str],
            forbidden_ocs: Sequence[str],
        ) -> FlextLdifProtocolsDomainEntry.Entry:
            """Strip declared attribute types and objectClasses through the facade."""
            ...

        def migrate(
            self,
            input_dir: Path | None = None,
            output_dir: Path | None = None,
            source_server: str = "rfc",
            target_server: str = "rfc",
            options: FlextLdifProtocolsBase.MigrationOutputOptions | None = None,
        ) -> p.Result[FlextLdifProtocolsResults.MigrationPipelineResult]:
            """Run the public LDIF migration pipeline."""
            ...

        def parse_ldif(
            self,
            value: str | Path,
            *,
            server_type: str | None = None,
        ) -> p.Result[FlextLdifProtocolsResults.ParseResponse]:
            """Parse LDIF content from text or file path."""
            ...

        def parse_ldif_file(
            self,
            path: Path,
            server_type: str | None = None,
            encoding: str = "utf-8",
        ) -> p.Result[FlextLdifProtocolsResults.ParseResponse]:
            """Parse LDIF content from a file path."""
            ...

        def parse_string(
            self,
            content: str,
            server_type: str | None = None,
        ) -> p.Result[FlextLdifProtocolsResults.ParseResponse]:
            """Parse LDIF content from a raw string."""
            ...

        def write(
            self,
            entries: Sequence[FlextLdifProtocolsDomainEntry.Entry]
            | m.Ldif.ParseResponse,
            *,
            server_type: str | None = None,
            format_options: FlextLdifProtocolsSettingsMigrate.WriteFormatOptions
            | None = None,
        ) -> p.Result[FlextLdifProtocolsResults.WriteResponse]:
            """Write canonical LDIF entries to text response."""
            ...

        def write_ldif_file(
            self,
            entries: Sequence[FlextLdifProtocolsDomainEntry.Entry]
            | m.Ldif.ParseResponse,
            path: Path,
            *,
            server_type: str | None = None,
            format_options: FlextLdifProtocolsSettingsMigrate.WriteFormatOptions
            | None = None,
        ) -> p.Result[FlextLdifProtocolsResults.WriteResponse]:
            """Write canonical LDIF entries to a file."""
            ...

        def write_to_string(
            self,
            entries: Sequence[FlextLdifProtocolsDomainEntry.Entry]
            | m.Ldif.ParseResponse,
            server_type: str | None = None,
            format_options: FlextLdifProtocolsSettingsMigrate.WriteFormatOptions
            | None = None,
        ) -> p.Result[str]:
            """Write LDIF entries to a string."""
            ...

        def validate_entries(
            self,
            entries: Sequence[FlextLdifProtocolsDomainEntry.Entry]
            | FlextLdifProtocolsResults.ParseResponse,
            validation_service: FlextLdifProtocolsBase.ValidationService | None = None,
        ) -> p.Result[FlextLdifProtocolsResults.ValidationResult]:
            """Validate list of entries."""
            ...

        def service_check(self) -> p.Result[FlextLdifProtocolsResults.AclResponse]:
            """Run the public ACL service wiring check."""
            ...

        def parse_acl_string(
            self,
            acl_string: str,
            server_type: str,
        ) -> p.Result[FlextLdifProtocolsDomainAcl.Acl]:
            """Parse one ACL string through the public facade DSL."""
            ...

        def extract_acls_from_entry(
            self,
            entry: FlextLdifProtocolsDomainEntry.Entry,
            server_type: str,
        ) -> p.Result[FlextLdifProtocolsResults.AclResponse]:
            """Extract ACLs from an entry through the public facade DSL."""
            ...

        def evaluate_acl_context(
            self,
            acls: Sequence[FlextLdifProtocolsDomainAcl.Acl],
            required_permissions: FlextLdifProtocolsDomainAcl.AclPermissions
            | t.MutableBoolMapping,
        ) -> p.Result[FlextLdifProtocolsResults.AclEvaluationResult]:
            """Evaluate ACLs through the public facade DSL."""
            ...

        def process_entries(
            self,
            entries: Sequence[FlextLdifProtocolsDomainEntry.Entry],
            options: FlextLdifProtocolsProcessing.ProcessEntriesOptions | None = None,
            **kwargs: t.JsonValue,
        ) -> p.Result[MutableSequence[FlextLdifProtocolsProcessing.ProcessingResult]]:
            """Process entries through the public facade DSL."""
            ...

        def calculate_for_entries(
            self,
            entries: Sequence[FlextLdifProtocolsDomainEntry.Entry]
            | FlextLdifProtocolsResults.ParseResponse,
        ) -> p.Result[FlextLdifProtocolsResults.EntriesStatistics]:
            """Calculate entry statistics through the public facade DSL."""
            ...


__all__: list[str] = ["FlextLdifProtocolsClient"]
