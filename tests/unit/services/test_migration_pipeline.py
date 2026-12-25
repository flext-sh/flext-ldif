"""Behavioral tests for LDIF migration pipeline orchestration.

These tests exercise only the public contract of the migration and processing
pipeline services: constructor-configured public fields, the ``r[T]`` outcome of
fallible operations (``execute`` / ``migrate_file`` / ``migrate_entries``), and
the public model state of the returned results. No private attributes, private
methods, or internal collaborators are touched.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import PurePath
from typing import TYPE_CHECKING, ClassVar

import flext_infra

import flext_ldif
import tests
from flext_ldif import services
from tests import c, p

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path

from tests import t


class TestsFlextLdifMigrationPipeline:
    """Public pipeline configuration, execution, and processing outcomes."""

    _BASIC_RFC_ENTRY_LDIF: ClassVar[str] = (
        "dn: cn=test,dc=example,dc=com\nobjectClass: person\ncn: test\n"
    )

    class TestsFlextLdifConfiguration:
        """Initialization contract observed on the public fields."""

        _KNOWN_COERCE_CASES: ClassVar[Mapping[str, tuple[str, str]]] = {
            key: case
            for key, case in c.Tests.MIGRATION_COERCE_CASES.items()
            if case[0] != c.Tests.MIGRATION_UNKNOWN_SERVER
        }

        @staticmethod
        def test_complete_protocol_accepts_entry_sequences_and_pathlike_files(
            migration_pipeline: p.Ldif.MigrationPipeline,
            migration_dirs: tuple[Path, Path],
        ) -> None:
            """The fixture exposes real migration operations through one protocol."""
            entry = tests.u.Tests.create_real_entry(
                dn=c.Tests.DN_TEST,
                attributes={"objectClass": ["person"], "cn": ["sequence"]},
            )
            tests.tm.ok(migration_pipeline.migrate_entries((entry,)))
            input_dir, output_dir = migration_dirs
            input_file = input_dir / "protocol.ldif"
            output_file = output_dir / "protocol.ldif"
            input_file.write_text(c.Tests.RFC_SAMPLE_LDIF_BASIC)
            outcome = tests.tm.ok(
                migration_pipeline.migrate_file(
                    PurePath(input_file),
                    PurePath(output_file),
                )
            )
            tests.tm.that(output_file.exists())
            tests.tm.that(outcome.output_files, eq=[str(output_file)])
            tests.tm.that(outcome.stats.processed_entries, eq=len(outcome.entries))

        @staticmethod
        def test_initialization_exposes_supplied_configuration(
            server: p.Ldif.ServerRegistry,
            migration_dirs: tuple[Path, Path],
        ) -> None:
            """Supplied directories and server types surface on public fields."""
            input_dir, output_dir = migration_dirs
            pipeline = services.FlextLdifMigrationPipeline(
                registry=server.registry,
                input_dir=input_dir,
                output_dir=output_dir,
                source_server_type=c.Ldif.ServerTypes.OID,
                target_server_type=c.Ldif.ServerTypes.OUD,
            )
            tests.tm.that(pipeline.input_dir, eq=input_dir)
            tests.tm.that(pipeline.output_dir, eq=output_dir)
            tests.tm.that(pipeline.source_server_type, eq=c.Ldif.ServerTypes.OID)
            tests.tm.that(pipeline.target_server_type, eq=c.Ldif.ServerTypes.OUD)

        @staticmethod
        def test_initialization_uses_model_owned_server_defaults(
            migration_pipeline: p.Ldif.MigrationPipeline,
        ) -> None:
            """Omitted selectors use their declaration owner's defaults."""
            defaults = tests.m.Ldif.MigrationPipelineOptions()
            tests.tm.that(
                migration_pipeline.source_server_type, eq=defaults.source_server_type
            )
            tests.tm.that(
                migration_pipeline.target_server_type, eq=defaults.target_server_type
            )

        @staticmethod
        @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
            ("source", "target"),
            [
                (c.Ldif.ServerTypes.OID, c.Ldif.ServerTypes.OUD),
                (c.Ldif.ServerTypes.OID, c.Ldif.ServerTypes.OPENLDAP),
                (c.Ldif.ServerTypes.OUD, c.Ldif.ServerTypes.OPENLDAP),
                (c.Ldif.ServerTypes.OPENLDAP, c.Ldif.ServerTypes.OID),
                (c.Ldif.ServerTypes.OPENLDAP, c.Ldif.ServerTypes.OUD),
                (c.Ldif.ServerTypes.RFC, c.Ldif.ServerTypes.RFC),
            ],
        )
        def test_initialization_preserves_server_type_pairs(
            source: c.Ldif.ServerTypes,
            target: c.Ldif.ServerTypes,
            server: p.Ldif.ServerRegistry,
        ) -> None:
            """Each known source/target pair round-trips onto the public fields."""
            pipeline = services.FlextLdifMigrationPipeline(
                registry=server.registry,
                source_server_type=source,
                target_server_type=target,
            )

            def is_source(value: c.Ldif.ServerTypes) -> bool:
                return value is source

            def is_target(value: c.Ldif.ServerTypes) -> bool:
                return value is target

            tests.tm.that(pipeline.source_server_type, where=is_source)
            tests.tm.that(pipeline.target_server_type, where=is_target)

        @staticmethod
        @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
            ("raw_server", "expected_server"),
            list(_KNOWN_COERCE_CASES.values()),
            ids=list(_KNOWN_COERCE_CASES),
        )
        def test_known_server_type_input_normalizes_on_public_fields(
            raw_server: str,
            expected_server: str,
            server: p.Ldif.ServerRegistry,
        ) -> None:
            """The configuration boundary parses aliases once, keeping enum identity."""
            configuration = tests.m.Ldif.TransformConfig.servers(
                source_server=raw_server,
                target_server=raw_server,
            )
            process = tests.tm.not_none(configuration.process_config)
            pipeline = flext_ldif.FlextLdif(
                registry=server.registry
            ).migration_pipeline(
                settings=configuration,
            )
            tests.tm.that(
                pipeline.source_server_type, eq=c.Ldif.ServerTypes(expected_server)
            )
            tests.tm.that(
                pipeline.target_server_type, eq=c.Ldif.ServerTypes(expected_server)
            )

            def is_source(value: c.Ldif.ServerTypes) -> bool:
                return value is process.source_server

            def is_target(value: c.Ldif.ServerTypes) -> bool:
                return value is process.target_server

            tests.tm.that(pipeline.source_server_type, where=is_source)
            tests.tm.that(pipeline.target_server_type, where=is_target)

        @staticmethod
        def test_unknown_server_type_input_is_rejected_at_configuration() -> None:
            """Invalid external selectors fail before the service is constructed."""
            with flext_infra.FlextInfraTestRunner.nodes.raises(tests.m.ValidationError):
                tests.m.Ldif.ProcessConfig.model_validate({
                    "source_server": c.Tests.MIGRATION_UNKNOWN_SERVER,
                    "target_server": c.Tests.MIGRATION_UNKNOWN_SERVER,
                })

        @staticmethod
        @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
            "value", [True, 1, [], {}]
        )
        def test_configuration_rejects_non_string_server_inputs(
            value: t.JsonValue,
        ) -> None:
            """The boundary rejects values outside the server selector contract."""
            with flext_infra.FlextInfraTestRunner.nodes.raises(
                tests.m.ValidationError
            ):
                tests.m.Ldif.ProcessConfig.model_validate({"source_server": value})

        @staticmethod
        @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
            "field", ["source_server_type", "target_server_type"]
        )
        def test_pipeline_rejects_explicit_null_selectors(
            field: str, server: p.Ldif.ServerRegistry
        ) -> None:
            """Omission uses a model default, while an explicit null is invalid."""
            with flext_infra.FlextInfraTestRunner.nodes.raises(tests.m.ValidationError):
                services.FlextLdifMigrationPipeline.model_validate({
                    "registry": server.registry,
                    field: None,
                })

    # ── execute() fallible outcomes ──────────────────────────────────────

    @staticmethod
    def test_execute_fails_without_input_dir(server: p.Ldif.ServerRegistry) -> None:
        """execute() returns failure naming input_dir when none was configured."""
        pipeline = services.FlextLdifMigrationPipeline(registry=server.registry)
        tests.tm.fail(pipeline.execute(), has="input_dir")

    @staticmethod
    def test_execute_fails_without_output_dir(
        migration_dirs: tuple[Path, Path],
        server: p.Ldif.ServerRegistry,
    ) -> None:
        """execute() returns failure naming output_dir when none was configured."""
        input_dir, _ = migration_dirs
        pipeline = services.FlextLdifMigrationPipeline(
            registry=server.registry,
            input_dir=input_dir,
        )
        tests.tm.fail(pipeline.execute(), has="output_dir")

    @staticmethod
    def test_execute_fails_when_input_dir_missing(
        server: p.Ldif.ServerRegistry,
        tmp_path: Path,
    ) -> None:
        """execute() reports 'not found' when the input directory is absent."""
        tests.tm.fail(
            services.FlextLdifMigrationPipeline(
                registry=server.registry,
                input_dir=tmp_path / "nonexistent",
                output_dir=tmp_path,
            ).execute(),
            has="not found",
        )

    @staticmethod
    def test_execute_creates_missing_output_dir(
        migration_dirs: tuple[Path, Path],
        server: p.Ldif.ServerRegistry,
        tmp_path: Path,
    ) -> None:
        """A successful execute() materializes the configured output directory."""
        input_dir, _ = migration_dirs
        nonexistent_output = tmp_path / "nonexistent"
        (input_dir / "test.ldif").write_text(
            TestsFlextLdifMigrationPipeline._BASIC_RFC_ENTRY_LDIF
        )
        pipeline = services.FlextLdifMigrationPipeline(
            registry=server.registry,
            input_dir=input_dir,
            output_dir=nonexistent_output,
        )
        tests.tm.ok(pipeline.execute())
        tests.tm.that(nonexistent_output.exists())

    @staticmethod
    def test_execute_with_empty_input_reports_zero_entries(
        migration_pipeline: p.Ldif.MigrationPipeline,
    ) -> None:
        """An empty input directory succeeds with zero total entries."""
        migration_result: p.Ldif.MigrationPipelineResult = tests.tm.ok(
            migration_pipeline.execute(),
        )
        tests.tm.that(migration_result.stats.total_entries, eq=0)

    @staticmethod
    def test_execute_rfc_to_rfc_processes_entries(
        migration_dirs: tuple[Path, Path],
        migration_pipeline: p.Ldif.MigrationPipeline,
    ) -> None:
        """An RFC-to-RFC run reports at least one processed entry."""
        input_dir, _ = migration_dirs
        (input_dir / "test.ldif").write_text(c.Tests.RFC_SAMPLE_LDIF_BASIC)
        migration_result: p.Ldif.MigrationPipelineResult = tests.tm.ok(
            migration_pipeline.execute(),
        )
        tests.tm.that(migration_result.stats.processed_entries, gte=1)

    @staticmethod
    def test_execute_aggregates_across_multiple_files(
        migration_dirs: tuple[Path, Path],
        migration_pipeline: p.Ldif.MigrationPipeline,
    ) -> None:
        """execute() sums entries across every ``*.ldif`` input file."""
        input_dir, _ = migration_dirs
        (input_dir / "schema.ldif").write_text(
            "dn: cn=schema\nobjectClass: top\ncn: schema\n",
        )
        (input_dir / "data.ldif").write_text(
            TestsFlextLdifMigrationPipeline._BASIC_RFC_ENTRY_LDIF
        )
        migration_result: p.Ldif.MigrationPipelineResult = tests.tm.ok(
            migration_pipeline.execute(),
        )
        tests.tm.that(migration_result.stats.total_entries, gte=2)

    @staticmethod
    def test_execute_propagates_the_first_file_failure(
        migration_dirs: tuple[Path, Path],
        migration_pipeline: p.Ldif.MigrationPipeline,
    ) -> None:
        """An unreadable input fails the directory instead of faking a zero result."""
        input_dir, _ = migration_dirs
        (input_dir / "bad.ldif").write_bytes(c.Tests.WRITER_INVALID_UTF8_BYTES)
        tests.tm.fail(migration_pipeline.execute())

    # ── migrate_entries() fallible outcomes ──────────────────────────────

    @staticmethod
    def test_migrate_entries_returns_migrated_entries(
        migration_pipeline: p.Ldif.MigrationPipeline,
    ) -> None:
        """migrate_entries() yields one output entry per input entry."""
        entries = [
            tests.m.Ldif.Entry(
                dn=tests.m.Ldif.DN(value=c.Tests.DN_TEST),
                attributes=tests.m.Ldif.Attributes(
                    attributes={"cn": ["test"], "objectClass": ["person"]},
                    attribute_metadata={},
                ),
            ),
        ]
        migrated: Sequence[p.Ldif.Entry] = tests.tm.ok(
            migration_pipeline.migrate_entries(entries),
        )
        tests.tm.that(len(migrated), eq=1)

    @staticmethod
    def test_migrate_entries_with_empty_list_returns_empty(
        migration_pipeline: p.Ldif.MigrationPipeline,
    ) -> None:
        """migrate_entries([]) succeeds with an empty result."""
        migrated: Sequence[p.Ldif.Entry] = tests.tm.ok(
            migration_pipeline.migrate_entries([]),
        )
        tests.tm.that(migrated, empty=True)

    @staticmethod
    def test_migrate_entries_base_dn_filters_out_of_scope_acl_bind_dn(
        server: p.Ldif.ServerRegistry,
    ) -> None:
        """base_dn threads to the OID→OUD ACL scope filter, dropping out-of-scope binds.

        Observable contract: the migrated entry's public ``aci`` attribute retains
        only the in-scope ACL clause and is rewritten to OUD syntax.
        """
        entry = tests.u.Tests.orclaci_base_dn_entry(dn="cn=users,dc=ctbc")
        pipeline = services.FlextLdifMigrationPipeline(
            registry=server.registry,
            source_server_type=c.Ldif.ServerTypes.OID,
            target_server_type=c.Ldif.ServerTypes.OUD,
            base_dn="dc=ctbc",
        )

        migrated = tests.tm.ok(
            pipeline.migrate_entries([
                entry,
                tests.u.Tests.oid_security_group_entry("cn=a,dc=ctbc"),
            ]),
        )
        acis = tests.tm.not_none(migrated[0].attributes).attributes["aci"]
        tests.tm.that(acis, length=1)
        tests.tm.that(acis[0], has='groupdn="ldap:///cn=a,dc=ctbc"')
        tests.tm.that(acis[0], lacks="cn=x,dc=other")

    # ── migrate_file() fallible outcomes and result state ────────────────

    @staticmethod
    def test_migrate_file_reports_total_entries(
        migration_dirs: tuple[Path, Path],
        migration_pipeline: p.Ldif.MigrationPipeline,
    ) -> None:
        """migrate_file() succeeds and reports the parsed entry count."""
        input_dir, _ = migration_dirs
        input_file = input_dir / "test.ldif"
        input_file.write_text(c.Tests.CONFIG_BASIC_ENTRY)
        migration_result: p.Ldif.MigrationPipelineResult = tests.tm.ok(
            migration_pipeline.migrate_file(input_file),
        )
        tests.tm.that(migration_result.stats.total_entries, gte=1)

    @staticmethod
    def test_migrate_file_fails_when_file_missing(
        migration_dirs: tuple[Path, Path],
        migration_pipeline: p.Ldif.MigrationPipeline,
    ) -> None:
        """migrate_file() on an absent path returns a 'not found' failure."""
        input_dir, _ = migration_dirs
        tests.tm.fail(
            migration_pipeline.migrate_file(input_dir / "nonexistent.ldif"),
            has="not found",
        )

    @staticmethod
    def test_migrate_file_fails_when_write_target_is_a_directory(
        migration_dirs: tuple[Path, Path],
        migration_pipeline: p.Ldif.MigrationPipeline,
    ) -> None:
        """A write that cannot complete surfaces as a 'Write failed' failure."""
        input_dir, output_dir = migration_dirs
        input_file = input_dir / c.Tests.MIGRATION_INPUT_FILENAME
        input_file.write_text(c.Tests.MIGRATION_SINGLE_ENTRY_LDIF)
        output_as_directory = output_dir / "existing_dir"
        output_as_directory.mkdir()
        tests.tm.fail(
            migration_pipeline.migrate_file(
                input_file,
                output_file=output_as_directory,
            ),
            has="atomic_write_text_file",
        )

    @staticmethod
    def test_migrate_file_fails_on_undecodable_input(
        migration_dirs: tuple[Path, Path],
        migration_pipeline: p.Ldif.MigrationPipeline,
    ) -> None:
        """Undecodable input retains the original reader failure without rewriting."""
        input_dir, _ = migration_dirs
        input_file = input_dir / c.Tests.MIGRATION_INPUT_FILENAME
        input_file.write_bytes(c.Tests.WRITER_INVALID_UTF8_BYTES)
        reader_failure = tests.u.Cli.files_read_text(input_file)
        tests.tm.fail(reader_failure)
        migration_failure = migration_pipeline.migrate_file(input_file)
        tests.tm.fail(migration_failure)
        tests.tm.that(
            migration_failure.error, eq=tests.tm.not_none(reader_failure.error)
        )

    # ── Migrate-file and processing execution behavior ───────────────────

    @staticmethod
    def test_migrate_file_fails_without_output_target(
        migration_dirs: tuple[Path, Path],
        server: p.Ldif.ServerRegistry,
    ) -> None:
        """migrate_file() fails when neither output_dir nor output_file is given."""
        input_dir, _ = migration_dirs
        input_file = input_dir / "test.ldif"
        input_file.write_text(c.Tests.RFC_SAMPLE_LDIF_BASIC)
        pipeline = services.FlextLdifMigrationPipeline(registry=server.registry)
        tests.tm.fail(pipeline.migrate_file(input_file, output_file=None))

    # ── FlextLdifProcessingPipeline (delegate) public contract ───────────

    @staticmethod
    def test_processing_execute_fails_without_entries(
        server: p.Ldif.ServerRegistry,
    ) -> None:
        """Processing execute() fails when no entry batch was provided."""
        tests.tm.fail(
            services.FlextLdifProcessingPipeline(
                registry=server.registry, transform_config=None
            ).execute(),
            has="No entries provided",
        )

    @staticmethod
    def test_processing_execute_succeeds_with_entries(
        server: p.Ldif.ServerRegistry,
    ) -> None:
        """Processing execute() succeeds when an entry batch is supplied."""
        entry = tests.m.Ldif.Entry(
            dn=tests.m.Ldif.DN(value=c.Tests.ANALYSIS_DN_VALID),
            attributes=tests.m.Ldif.Attributes(attributes={}),
        )
        tests.tm.ok(
            services.FlextLdifProcessingPipeline(
                registry=server.registry,
                transform_config=None,
                entries_input=[entry],
            ).execute(),
        )

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "field", ["normalize_dns", "normalize_attrs"]
    )
    def test_processing_execute_succeeds_with_normalization_config(
        field: str,
        server: p.Ldif.ServerRegistry,
    ) -> None:
        """Normalization flags with a process_config execute successfully."""
        transform_config = tests.m.Ldif.TransformConfig.model_validate({
            field: True,
            "process_config": tests.m.Ldif.ProcessConfig(),
        })
        tests.tm.ok(
            services.FlextLdifProcessingPipeline(
                registry=server.registry,
                transform_config=transform_config,
                entries_input=[],
            ).execute(),
        )
