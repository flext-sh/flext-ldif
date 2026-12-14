"""Behavioral integration tests for LDIF settings and railway composition.

Test suite verifying OBSERVABLE PUBLIC BEHAVIOR:
    - FlextLdifSettings public configuration contract (encoding, strict flag)
    - Worker-capacity invariant on the processing options SSOT
    - Railway-oriented r composition (write -> parse -> validate) round-trip
    - Write/parse idempotence preserving DN and attribute payloads
    - Failure channel for unreadable sources and empty-input edge case

Copyright (c) 2025 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT

"""

from __future__ import annotations

import codecs
from typing import TYPE_CHECKING

import flext_infra

import tests

if TYPE_CHECKING:
    from pathlib import Path

from tests import p


@flext_infra.FlextInfraTestRunner.nodes.mark.integration
class TestsFlextLdifRealLdapConfig:
    """Public-contract tests for LDIF settings and railway composition."""

    @flext_infra.FlextInfraTestRunner.nodes.fixture
    @staticmethod
    def flext_api() -> p.Ldif.LdifClient:
        """Ldif API instance under test.

        Returns:
            The resulting ``p.Ldif.LdifClient``.

        """
        return tests.ldif()

    @flext_infra.FlextInfraTestRunner.nodes.fixture
    @staticmethod
    def sample_entry() -> p.Ldif.Entry:
        """Build a valid inetOrgPerson entry through the public model API.

        Returns:
            The resulting ``m.Ldif.Entry``.

        """
        result = tests.m.Ldif.Entry.create(
            dn="cn=RailwayTest,ou=people,dc=example,dc=com",
            attributes={
                "objectClass": ["person", "inetOrgPerson"],
                "cn": ["RailwayTest"],
                "sn": ["Test"],
                "mail": ["railway@example.com"],
            },
            metadata=None,
        )
        tests.tm.ok(result)
        entry: p.Ldif.Entry = result.value
        return entry

    # -- settings contract ------------------------------------------------

    @staticmethod
    def test_settings_encoding_is_a_usable_codec(
        flext_api: p.Ldif.LdifClient,
    ) -> None:
        """The configured LDIF encoding resolves to a real Python codec."""
        encoding = flext_api.settings.Ldif.ldif_encoding

        # A settings value that is not a resolvable codec is a broken contract.
        tests.tm.that(codecs.lookup(encoding).name, where=bool)

    @staticmethod
    def test_settings_strict_validation_is_boolean(
        flext_api: p.Ldif.LdifClient,
    ) -> None:
        """The strict-validation flag is exposed as a plain bool."""
        tests.tm.that(flext_api.settings.Ldif.ldif_strict_validation, is_=bool)

    @staticmethod
    def test_process_options_expose_positive_worker_capacity() -> None:
        """Processing options always advertise at least one worker (SSOT)."""
        options = tests.m.Ldif.ProcessEntriesOptions(processor_name="transform")
        tests.tm.that(options.max_workers >= 1)

    # -- railway composition ----------------------------------------------

    @staticmethod
    def test_railway_write_parse_validate_preserves_entry(
        flext_api: p.Ldif.LdifClient,
        sample_entry: p.Ldif.Entry,
        tmp_path: Path,
    ) -> None:
        """Write, parse, then validate yields the original entry intact."""
        output_file = tmp_path / "railway.ldif"

        result = (
            flext_api
            .write_ldif_file([sample_entry], output_file)
            .flat_map(lambda _: flext_api.parse_ldif(output_file))
            .flat_map(
                lambda parsed: flext_api.validate_entries(parsed.entries).map(
                    lambda _: parsed,
                ),
            )
        )

        tests.tm.ok(result)
        parsed_entries = result.value.entries
        tests.tm.that(len(parsed_entries), eq=1)
        round_tripped = parsed_entries[0]
        tests.tm.that(round_tripped.dn_str, eq=sample_entry.dn_str)
        tests.tm.that(round_tripped.attributes_dict["mail"], eq=["railway@example.com"])

    @staticmethod
    def test_write_to_string_then_parse_is_idempotent(
        flext_api: p.Ldif.LdifClient,
        sample_entry: p.Ldif.Entry,
    ) -> None:
        """Serialize-to-string then parse-back preserves DN and attributes."""
        parsed = flext_api.write_to_string([sample_entry]).flat_map(
            flext_api.parse_string,
        )

        tests.tm.ok(parsed)
        entries = parsed.value.entries
        tests.tm.that(len(entries), eq=1)
        tests.tm.that(entries[0].dn_str, eq=sample_entry.dn_str)
        tests.tm.that(
            entries[0].attributes_dict["objectClass"],
            eq=sample_entry.attributes_dict["objectClass"],
        )

    @staticmethod
    def test_validate_entries_reports_full_success(
        flext_api: p.Ldif.LdifClient,
        sample_entry: p.Ldif.Entry,
    ) -> None:
        """Validating a well-formed entry yields a passing ValidationResult."""
        result = flext_api.validate_entries([sample_entry])

        tests.tm.ok(result)
        validation = result.value
        tests.tm.ok(validation.valid)
        tests.tm.that(validation.total_entries, eq=1)
        tests.tm.that(validation.errors, eq=[])

    # -- edge cases and failure channel -----------------------------------

    @staticmethod
    def test_parse_missing_file_fails_with_descriptive_error(
        flext_api: p.Ldif.LdifClient,
        tmp_path: Path,
    ) -> None:
        """Parsing a nonexistent path returns a failure, never a fake success."""
        missing = tmp_path / "does_not_exist.ldif"

        result = flext_api.parse_ldif(missing)

        tests.tm.fail(result)
        error = tests.tm.not_none(result.error)
        tests.tm.that(error.lower(), has="not found")

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "content",
        [
            flext_infra.FlextInfraTestRunner.nodes.param("", id="empty-string"),
            flext_infra.FlextInfraTestRunner.nodes.param("\n\n", id="blank-lines-only"),
            flext_infra.FlextInfraTestRunner.nodes.param(
                "# only a comment\n", id="comment-only"
            ),
        ],
    )
    def test_parse_content_without_entries_succeeds_empty(
        flext_api: p.Ldif.LdifClient,
        content: str,
    ) -> None:
        """Content carrying no records parses to a successful empty result."""
        result = flext_api.parse_string(content)

        tests.tm.ok(result)
        tests.tm.that(result.value.entries, eq=[])
