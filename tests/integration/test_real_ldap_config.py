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

from flext_infra import FlextInfraTestRunner

from tests import ldif, m, p, tm

if TYPE_CHECKING:
    from pathlib import Path


@FlextInfraTestRunner.nodes.mark.integration
class TestsFlextLdifRealLdapConfig:
    """Public-contract tests for LDIF settings and railway composition."""

    @FlextInfraTestRunner.nodes.fixture
    @staticmethod
    def flext_api() -> p.Ldif.LdifClient:
        """Ldif API instance under test.

        Returns:
            The resulting ``p.Ldif.LdifClient``.

        """
        return ldif()

    @FlextInfraTestRunner.nodes.fixture
    @staticmethod
    def sample_entry() -> p.Ldif.Entry:
        """Build a valid inetOrgPerson entry through the public model API.

        Returns:
            The resulting ``m.Ldif.Entry``.

        """
        result = m.Ldif.Entry.create(
            dn="cn=RailwayTest,ou=people,dc=example,dc=com",
            attributes={
                "objectClass": ["person", "inetOrgPerson"],
                "cn": ["RailwayTest"],
                "sn": ["Test"],
                "mail": ["railway@example.com"],
            },
            metadata=None,
        )
        tm.ok(result)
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
        tm.that(codecs.lookup(encoding).name, where=bool)

    @staticmethod
    def test_settings_strict_validation_is_boolean(
        flext_api: p.Ldif.LdifClient,
    ) -> None:
        """The strict-validation flag is exposed as a plain bool."""
        tm.that(flext_api.settings.Ldif.ldif_strict_validation, is_=bool)

    @staticmethod
    def test_process_options_expose_positive_worker_capacity() -> None:
        """Processing options always advertise at least one worker (SSOT)."""
        options = m.Ldif.ProcessEntriesOptions(processor_name="transform")
        tm.that(options.max_workers >= 1)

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

        tm.ok(result)
        parsed_entries = result.value.entries
        tm.that(len(parsed_entries), eq=1)
        round_tripped = parsed_entries[0]
        tm.that(round_tripped.dn_str, eq=sample_entry.dn_str)
        tm.that(round_tripped.attributes_dict["mail"], eq=["railway@example.com"])

    @staticmethod
    def test_write_to_string_then_parse_is_idempotent(
        flext_api: p.Ldif.LdifClient,
        sample_entry: p.Ldif.Entry,
    ) -> None:
        """Serialize-to-string then parse-back preserves DN and attributes."""
        parsed = flext_api.write_to_string([sample_entry]).flat_map(
            flext_api.parse_string,
        )

        tm.ok(parsed)
        entries = parsed.value.entries
        tm.that(len(entries), eq=1)
        tm.that(entries[0].dn_str, eq=sample_entry.dn_str)
        tm.that(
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

        tm.ok(result)
        validation = result.value
        tm.ok(validation.valid)
        tm.that(validation.total_entries, eq=1)
        tm.that(validation.errors, eq=[])

    # -- edge cases and failure channel -----------------------------------

    @staticmethod
    def test_parse_missing_file_fails_with_descriptive_error(
        flext_api: p.Ldif.LdifClient,
        tmp_path: Path,
    ) -> None:
        """Parsing a nonexistent path returns a failure, never a fake success."""
        missing = tmp_path / "does_not_exist.ldif"

        result = flext_api.parse_ldif(missing)

        tm.fail(result)
        error = tm.not_none(result.error)
        tm.that(error.lower(), has="not found")

    @staticmethod
    @FlextInfraTestRunner.nodes.mark.parametrize(
        "content",
        [
            FlextInfraTestRunner.nodes.param("", id="empty-string"),
            FlextInfraTestRunner.nodes.param("\n\n", id="blank-lines-only"),
            FlextInfraTestRunner.nodes.param("# only a comment\n", id="comment-only"),
        ],
    )
    def test_parse_content_without_entries_succeeds_empty(
        flext_api: p.Ldif.LdifClient,
        content: str,
    ) -> None:
        """Content carrying no records parses to a successful empty result."""
        result = flext_api.parse_string(content)

        tm.ok(result)
        tm.that(result.value.entries, eq=[])
