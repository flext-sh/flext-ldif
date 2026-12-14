"""Behavioral integration tests for LDIF fixtures across all servers.

Exercises the public FlextLdif contract (parse/write/validate) against the
real fixture corpus for RFC, OID, OUD, and OpenLDAP2. Every assertion targets
observable behavior: the ``r[T]`` outcome, public response models, and the
public state of parsed ``Entry`` models -- never private attributes or
internal collaborators.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import flext_infra

import tests
from tests import c, p

if TYPE_CHECKING:
    from pathlib import Path


class TestsFlextLdifLdifFixturesIntegration:
    """Behavioral tests for the public LDIF parse/write/validate contract."""

    # (server subdirectory, fixture filename, minimum entry count)
    _FIXTURE_CASES: tuple[tuple[str, str, int], ...] = (
        (c.Tests.RFC, "rfc_entries_fixtures.ldif", 14),
        (c.Tests.OID, "oid_entries_fixtures.ldif", 1),
        (c.Tests.OUD, "oud_entries_fixtures.ldif", 1),
        ("openldap2", "openldap2_entries_fixtures.ldif", 1),
        ("openldap2", "openldap2_integration_fixtures.ldif", 45),
    )

    @flext_infra.FlextInfraTestRunner.nodes.fixture
    @staticmethod
    def ldif_client() -> p.Ldif.LdifClient:
        """Provide the public FlextLdif facade under test.

        Returns:
            The resulting ``p.Ldif.LdifClient``.

        """
        return tests.ldif

    @staticmethod
    def _fixture_path(subdir: str, filename: str) -> Path:
        """Resolve a fixture path from its server subdirectory and filename.

        Returns:
            The resulting ``Path``.

        """
        fixture_path: Path = c.Tests.FIXTURES_DIR / subdir / filename
        return fixture_path

    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("subdir", "filename", "min_entries"), _FIXTURE_CASES
    )
    def test_parse_succeeds_and_yields_expected_minimum_entries(
        self,
        ldif_client: p.Ldif.LdifClient,
        subdir: str,
        filename: str,
        min_entries: int,
    ) -> None:
        """Parse a valid fixture successfully.

        At least the expected number of entries is returned.

        """
        result = ldif_client.parse_ldif(self._fixture_path(subdir, filename))

        tests.tm.ok(result)
        entries = result.value.entries
        if len(entries) < min_entries:
            message = (
                f"Expected >= {min_entries} entries from {filename}, got {len(entries)}"
            )
            tests.tm.reject(message)

    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("subdir", "filename", "min_entries"), _FIXTURE_CASES
    )
    def test_every_parsed_entry_exposes_a_wellformed_dn(
        self,
        ldif_client: p.Ldif.LdifClient,
        subdir: str,
        filename: str,
        min_entries: int,
    ) -> None:
        """Every parsed entry publishes a non-empty, attribute=value shaped DN."""
        result = ldif_client.parse_ldif(self._fixture_path(subdir, filename))

        tests.tm.ok(result)
        tests.tm.that(len(result.value.entries) >= min_entries, truth=True)
        for entry in result.value.entries:
            dn = tests.tm.not_none(entry.dn)
            dn_value = dn.value
            if not dn_value:
                message = f"entry in {filename} has empty DN"
                tests.tm.reject(message)
            tests.tm.that(entry.dn_str, eq=dn_value)
            tests.tm.that(dn_value, has="=")

    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("subdir", "filename", "min_entries"), _FIXTURE_CASES
    )
    def test_statistics_total_matches_returned_entry_count(
        self,
        ldif_client: p.Ldif.LdifClient,
        subdir: str,
        filename: str,
        min_entries: int,
    ) -> None:
        """Reported statistics agree with the number of entries returned."""
        response = ldif_client.parse_ldif(self._fixture_path(subdir, filename)).value

        tests.tm.that(response.statistics.total_entries, eq=len(response.entries))
        tests.tm.that(len(response.entries) >= min_entries, truth=True)
        tests.tm.that(response.detected_server_type, truth=True)

    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("subdir", "filename", "min_entries"), _FIXTURE_CASES
    )
    def test_write_then_reparse_preserves_entry_count(
        self,
        ldif_client: p.Ldif.LdifClient,
        subdir: str,
        filename: str,
        min_entries: int,
    ) -> None:
        """Writing parsed entries and reparsing the output round-trips the count."""
        parsed = ldif_client.parse_ldif(self._fixture_path(subdir, filename))
        tests.tm.ok(parsed)
        original = parsed.value.entries
        tests.tm.that(len(original) >= min_entries, truth=True)

        written = ldif_client.write(original)
        tests.tm.ok(written)
        content = written.value.content
        if not content:
            message = f"write produced empty content for {filename}"
            tests.tm.reject(message)

        reparsed = ldif_client.parse_string(content)
        tests.tm.ok(reparsed)
        tests.tm.that(len(reparsed.value.entries), eq=len(original))

    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("subdir", "filename", "min_entries"), _FIXTURE_CASES
    )
    def test_validate_entries_reports_success_for_wellformed_fixtures(
        self,
        ldif_client: p.Ldif.LdifClient,
        subdir: str,
        filename: str,
        min_entries: int,
    ) -> None:
        """Validating well-formed fixture entries yields a passing validation result."""
        entries = ldif_client.parse_ldif(
            self._fixture_path(subdir, filename),
        ).value.entries

        tests.tm.that(len(entries) >= min_entries, truth=True)
        validation = ldif_client.validate_entries(entries)

        tests.tm.ok(validation)
        report = validation.value
        if not report.valid:
            message = f"fixture {filename} unexpectedly invalid: {report.errors}"
            tests.tm.reject(message)
        tests.tm.that(report.total_entries, eq=len(entries))
        tests.tm.that(report.invalid_entries, eq=0)

    def test_parse_string_matches_parse_ldif_for_same_content(
        self,
        ldif_client: p.Ldif.LdifClient,
    ) -> None:
        """Parsing a file and parsing its written content produce identical DNs."""
        path = self._fixture_path(c.Tests.RFC, "rfc_entries_fixtures.ldif")
        from_file = ldif_client.parse_ldif(path)
        tests.tm.ok(from_file)

        content = ldif_client.write(from_file.value.entries).value.content
        content = tests.tm.not_none(content)
        from_string = ldif_client.parse_string(content)
        tests.tm.ok(from_string)

        tests.tm.that(
            [e.dn_str for e in from_string.value.entries],
            eq=[e.dn_str for e in from_file.value.entries],
        )

    def test_parse_missing_file_fails_with_informative_error(
        self,
        ldif_client: p.Ldif.LdifClient,
    ) -> None:
        """Parsing a nonexistent fixture returns a failure naming the missing path."""
        missing = self._fixture_path(c.Tests.RFC, "does_not_exist.ldif")

        result = ldif_client.parse_ldif(missing)

        tests.tm.fail(result)
        tests.tm.not_none(result.error)
        tests.tm.that(result.error, has="does_not_exist.ldif")
