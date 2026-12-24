"""Behavioral integration tests for the ``ldif`` public facade.

Exercises the observable parse/validate/write contract of :class:`FlextLdif`
through its public API only: fallible operations are asserted via the
``FlextResult`` outcome (``.success`` / ``.unwrap`` / ``.error`` / combinators),
public model state via published fields, and pipeline invariants such as
parse-write-parse idempotence.

Copyright (c) 2025 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT

"""

from __future__ import annotations

from typing import TYPE_CHECKING, ClassVar

import flext_infra

import tests

if TYPE_CHECKING:
    from pathlib import Path


class TestsFlextLdifPipelineIntegration:
    """Behavioral contract tests for ``ldif`` facade workflows."""

    SINGLE_ENTRY: ClassVar[str] = (
        "dn: cn=test,dc=example,dc=com\n"
        "objectClass: person\n"
        "cn: test\n"
        "sn: Test\n"
        "mail: test@example.com\n"
    )
    THREE_ENTRIES: ClassVar[str] = (
        "dn: cn=user1,dc=example,dc=com\nobjectClass: person\ncn: user1\nsn: User1\n\n"
        "dn: cn=user2,dc=example,dc=com\nobjectClass: person\ncn: user2\nsn: User2\n\n"
        "dn: cn=user3,dc=example,dc=com\nobjectClass: person\ncn: user3\nsn: User3\n"
    )
    GROUP_ENTRY: ClassVar[str] = (
        "dn: cn=group,dc=example,dc=com\n"
        "objectClass: groupOfNames\n"
        "cn: group\n"
        "member: cn=user1,dc=example,dc=com\n"
        "member: cn=user2,dc=example,dc=com\n"
        "member: cn=user3,dc=example,dc=com\n"
    )
    WITH_HEADER: ClassVar[str] = (
        "version: 1\n"
        "# Comment line\n"
        "dn: cn=test,dc=example,dc=com\n"
        "objectClass: person\n"
        "cn: test\n"
        "sn: Test\n"
    )

    @staticmethod
    def _dn_value(entry: tests.p.Ldif.Entry) -> str:
        """Return the public DN string, asserting the contract populated it."""
        dn = tests.tm.not_none(entry.dn)
        return dn.value

    @staticmethod
    def _attributes(entry: tests.p.Ldif.Entry) -> tests.t.MutableStrSequenceMapping:
        """Return the public attribute mapping, asserting it was populated."""
        validated_attributes = tests.tm.not_none(entry.attributes)
        attributes: tests.t.MutableStrSequenceMapping = validated_attributes.attributes
        return attributes

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("content", "expected_count"),
        [
            (SINGLE_ENTRY, 1),
            (THREE_ENTRIES, 3),
            (GROUP_ENTRY, 1),
            (WITH_HEADER, 1),
            ("", 0),
        ],
    )
    def test_parse_ldif_returns_expected_entry_count(
        content: str,
        expected_count: int,
    ) -> None:
        """parse_ldif succeeds and yields the expected number of entries."""
        result = tests.ldif().parse_ldif(content)

        tests.tm.ok(result)
        tests.tm.that(len(result.unwrap().entries), eq=expected_count)

    def test_parse_ldif_preserves_distinguished_name(self) -> None:
        """The parsed entry exposes the source DN through its public value."""
        response = tests.ldif().parse_ldif(self.SINGLE_ENTRY).unwrap()

        tests.tm.that(
            self._dn_value(response.entries[0]), eq="cn=test,dc=example,dc=com"
        )

    def test_parse_ldif_preserves_attribute_values(self) -> None:
        """Parsed attributes are exposed verbatim via the public mapping."""
        response = tests.ldif().parse_ldif(self.SINGLE_ENTRY).unwrap()

        attributes = self._attributes(response.entries[0])
        tests.tm.that(attributes["cn"], eq=["test"])
        tests.tm.that(attributes["sn"], eq=["Test"])
        tests.tm.that(attributes["mail"], eq=["test@example.com"])

    def test_parse_ldif_preserves_multivalued_attribute_ordering(self) -> None:
        """Repeated attributes surface as an ordered list of every value."""
        response = tests.ldif().parse_ldif(self.GROUP_ENTRY).unwrap()

        members = self._attributes(response.entries[0])["member"]
        tests.tm.that(
            members,
            eq=[
                "cn=user1,dc=example,dc=com",
                "cn=user2,dc=example,dc=com",
                "cn=user3,dc=example,dc=com",
            ],
        )

    def test_parse_ldif_ignores_version_and_comment_header(self) -> None:
        """RFC header lines are consumed without becoming entry attributes."""
        response = tests.ldif().parse_ldif(self.WITH_HEADER).unwrap()

        attributes = self._attributes(response.entries[0])
        tests.tm.that(attributes, has="cn")
        tests.tm.that(attributes, lacks="version")

    @staticmethod
    def test_parse_ldif_reports_detected_server_type() -> None:
        """A generic document is detected as the RFC server type."""
        response = (
            tests
            .ldif()
            .parse_ldif(TestsFlextLdifPipelineIntegration.SINGLE_ENTRY)
            .unwrap()
        )

        tests.tm.that(response.detected_server_type, eq="rfc")

    @staticmethod
    def test_parse_ldif_statistics_match_entry_count() -> None:
        """The response statistics agree with the observable entry list."""
        response = (
            tests
            .ldif()
            .parse_ldif(TestsFlextLdifPipelineIntegration.THREE_ENTRIES)
            .unwrap()
        )

        tests.tm.that(response.statistics.total_entries, eq=len(response.entries))

    def test_parse_ldif_from_file_path(self, tmp_path: Path) -> None:
        """Parsing a filesystem path yields the same entries as a string."""
        ldif_file = tmp_path / "test.ldif"
        ldif_file.write_text(self.SINGLE_ENTRY)

        response = tests.ldif().parse_ldif(ldif_file).unwrap()

        tests.tm.that(len(response.entries), eq=1)
        tests.tm.that(
            self._dn_value(response.entries[0]), eq="cn=test,dc=example,dc=com"
        )

    @staticmethod
    def test_parse_ldif_missing_file_fails_with_error(tmp_path: Path) -> None:
        """A non-existent path yields a failure carrying a descriptive error."""
        missing = tmp_path / "does-not-exist.ldif"

        result = tests.ldif().parse_ldif(missing)

        tests.tm.fail(result.success)
        error = tests.tm.not_none(result.error)
        tests.tm.that(error.lower(), has="not found")

    @staticmethod
    def test_parse_map_combinator_projects_entry_count() -> None:
        """FlextResult.map transforms the success value without unwrapping."""
        count = (
            tests
            .ldif()
            .parse_ldif(TestsFlextLdifPipelineIntegration.THREE_ENTRIES)
            .map(lambda r: len(r.entries))
        )

        tests.tm.ok(count)
        tests.tm.that(count.unwrap(), eq=3)

    @staticmethod
    def test_validate_entries_accepts_wellformed_entries() -> None:
        """Validation of parsed entries succeeds through the public API."""
        api = tests.ldif()
        entries = (
            api
            .parse_ldif(TestsFlextLdifPipelineIntegration.SINGLE_ENTRY)
            .unwrap()
            .entries
        )

        tests.tm.ok(api.validate_entries(entries))

    @staticmethod
    def test_write_produces_content_and_statistics() -> None:
        """Writing entries returns serialized content plus matching statistics."""
        api = tests.ldif()
        entries = (
            api
            .parse_ldif(TestsFlextLdifPipelineIntegration.SINGLE_ENTRY)
            .unwrap()
            .entries
        )

        written = api.write(entries).unwrap()

        tests.tm.not_none(written.content)
        tests.tm.that(written.content, has="dn: cn=test,dc=example,dc=com")
        tests.tm.that(written.statistics.total_entries, eq=1)

    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "content", [SINGLE_ENTRY, THREE_ENTRIES, GROUP_ENTRY]
    )
    def test_parse_write_parse_roundtrip_is_idempotent(self, content: str) -> None:
        """Re-parsing serialized output reproduces DNs and attributes exactly."""
        api = tests.ldif()
        original = api.parse_ldif(content).unwrap().entries

        serialized = api.write_to_string(original).unwrap()
        reparsed = api.parse_ldif(serialized).unwrap().entries

        tests.tm.that(
            [self._dn_value(e) for e in reparsed],
            eq=[self._dn_value(e) for e in original],
        )
        tests.tm.that(
            [self._attributes(e) for e in reparsed],
            eq=[self._attributes(e) for e in original],
        )
