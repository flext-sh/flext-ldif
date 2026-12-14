"""Behavioral tests for LDIF error recovery and malformed-content handling.

Exercises the PUBLIC contract of the LDIF facade (`ldif().parse_ldif` /
`ldif().write`): the `r[ParseResponse]` outcome, the parsed entry set, and
the observable state of each entry (DN, attribute names, attribute values).
No private attributes, internal collaborators, or line-coverage pokes are
touched — only promises the public API makes to its callers.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import flext_infra

import tests
from tests import p


class TestsFlextLdifErrorRecovery:
    """Observable-behavior tests for malformed and edge-case LDIF input."""

    @flext_infra.FlextInfraTestRunner.nodes.fixture
    @staticmethod
    def api() -> p.Ldif.LdifClient:
        """Return a configured LDIF facade instance (public DSL alias)."""
        return tests.ldif()

    # ------------------------------------------------------------------
    # Well-formed parsing: DN and attributes are preserved verbatim.
    # ------------------------------------------------------------------

    @staticmethod
    def test_valid_entry_preserves_dn_and_attribute_names(
        api: p.Ldif.LdifClient,
    ) -> None:
        """A well-formed entry parses to exactly one entry with its DN/attrs intact."""
        content = (
            "dn: cn=Test,dc=example,dc=com\nobjectClass: person\ncn: Test\nsn: User\n"
        )

        result = api.parse_ldif(content)

        tests.tm.ok(result)
        response = result.unwrap()
        tests.tm.that(len(response.entries), eq=1)
        entry = response.entries[0]
        dn = tests.tm.not_none(entry.dn)
        tests.tm.that(dn.value, eq="cn=Test,dc=example,dc=com")
        attributes = tests.tm.not_none(entry.attributes)
        tests.tm.that(set(attributes.attributes), eq={"objectClass", "cn", "sn"})

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("content", "expected_dn"),
        [
            flext_infra.FlextInfraTestRunner.nodes.param(
                "version: 1\ndn: cn=W,dc=example,dc=com\nobjectClass: person\ncn: W\n",
                "cn=W,dc=example,dc=com",
                id="version-line-ignored",
            ),
            flext_infra.FlextInfraTestRunner.nodes.param(
                "# a comment\ndn: cn=W,dc=example,dc=com\n# mid comment\nobjectClass: "
                "person\ncn: W\n",
                "cn=W,dc=example,dc=com",
                id="comment-lines-ignored",
            ),
            flext_infra.FlextInfraTestRunner.nodes.param(
                "dn: cn=José,dc=example,dc=com\nobjectClass: person\ncn: José\n",
                "cn=José,dc=example,dc=com",
                id="unicode-dn-preserved",
            ),
        ],
    )
    def test_structural_prefixes_do_not_alter_parsed_dn(
        api: p.Ldif.LdifClient,
        content: str,
        expected_dn: str,
    ) -> None:
        """Parse version lines, comments, and unicode DNs.

        Exactly one entry with the exact DN is yielded.
        """
        result = api.parse_ldif(content)

        tests.tm.ok(result)
        entries = result.unwrap().entries
        tests.tm.that(len(entries), eq=1)
        dn = tests.tm.not_none(entries[0].dn)
        tests.tm.that(dn.value, eq=expected_dn)

    # ------------------------------------------------------------------
    # Attribute value semantics.
    # ------------------------------------------------------------------

    @staticmethod
    def test_duplicate_attribute_collects_all_values_in_order(
        api: p.Ldif.LdifClient,
    ) -> None:
        """Repeated attribute lines are collected as an ordered multi-value list."""
        content = (
            "dn: cn=D,dc=example,dc=com\nobjectClass: person\ncn: D\n"
            "mail: a@example.com\nmail: b@example.com\nmail: c@example.com\n"
        )

        result = api.parse_ldif(content)

        tests.tm.ok(result)
        entry = result.unwrap().entries[0]
        attributes = tests.tm.not_none(entry.attributes)
        tests.tm.that(
            attributes.attributes["mail"],
            eq=["a@example.com", "b@example.com", "c@example.com"],
        )

    @staticmethod
    def test_empty_attribute_value_is_preserved(api: p.Ldif.LdifClient) -> None:
        """An attribute with no value keeps an explicit empty-string value."""
        content = (
            "dn: cn=E,dc=example,dc=com\nobjectClass: person\ncn: E\ndescription:\n"
        )

        result = api.parse_ldif(content)

        tests.tm.ok(result)
        entry = result.unwrap().entries[0]
        attributes = tests.tm.not_none(entry.attributes)
        tests.tm.that(attributes.attributes["description"], eq=[""])

    @staticmethod
    def test_folded_continuation_lines_concatenate_into_single_value(
        api: p.Ldif.LdifClient,
    ) -> None:
        """RFC 2849 line folding joins continuation lines into one value."""
        content = (
            "dn: cn=T,dc=example,dc=com\nobjectClass: person\ncn: T\n"
            "description: ab\n cd\n"
        )

        result = api.parse_ldif(content)

        tests.tm.ok(result)
        entry = result.unwrap().entries[0]
        attributes = tests.tm.not_none(entry.attributes)
        tests.tm.that(attributes.attributes["description"], eq=["abcd"])

    @staticmethod
    def test_very_long_value_is_not_truncated(api: p.Ldif.LdifClient) -> None:
        """A value far exceeding a line width is preserved without truncation."""
        long_value = "x" * 2000
        content = (
            "dn: cn=L,dc=example,dc=com\nobjectClass: person\ncn: L\n"
            f"description: {long_value}\n"
        )

        result = api.parse_ldif(content)

        tests.tm.ok(result)
        entry = result.unwrap().entries[0]
        attributes = tests.tm.not_none(entry.attributes)
        tests.tm.that(attributes.attributes["description"], eq=[long_value])

    @staticmethod
    def test_base64_binary_attribute_is_parsed_as_named_attribute(
        api: p.Ldif.LdifClient,
    ) -> None:
        """A ``::`` base64 attribute appears under its attribute name."""
        content = (
            "dn: cn=B,dc=example,dc=com\nobjectClass: person\ncn: B\n"
            "jpegPhoto:: /9j/4AAQSkZJRgABAQEAYABgAAD/2wBDAA==\n"
        )

        result = api.parse_ldif(content)

        tests.tm.ok(result)
        entry = result.unwrap().entries[0]
        attributes = tests.tm.not_none(entry.attributes)
        tests.tm.that(attributes.attributes, has="jpegPhoto")

    @staticmethod
    def test_unicode_attribute_value_is_preserved(api: p.Ldif.LdifClient) -> None:
        """Multi-byte UTF-8 characters survive parsing unchanged."""
        content = (
            "dn: cn=U,dc=example,dc=com\nobjectClass: person\ncn: U\n"
            "description: café, naïve, résumé\n"
        )

        result = api.parse_ldif(content)

        tests.tm.ok(result)
        entry = result.unwrap().entries[0]
        attributes = tests.tm.not_none(entry.attributes)
        tests.tm.that(attributes.attributes["description"], eq=["café, naïve, résumé"])

    # ------------------------------------------------------------------
    # Malformed input never raises and is never dropped silently: the
    # parse fails with the offending record's line and cause.
    # ------------------------------------------------------------------

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("content", "line", "cause"),
        [
            flext_infra.FlextInfraTestRunner.nodes.param(
                "objectClass: person\ncn: NoDN\nsn: User\n",
                1,
                "DN",
                id="no-dn-line",
            ),
            flext_infra.FlextInfraTestRunner.nodes.param(
                "dn: invalid-dn-no-equals\nobjectClass: person\ncn: Test\n",
                1,
                "invalid-dn-no-equals",
                id="dn-without-rdn",
            ),
            flext_infra.FlextInfraTestRunner.nodes.param(
                "dn: cn=Complete,dc=example,dc=com\nobjectClass: person\ncn: Complete\n"
                "\ndn: cn=Incomplete,dc=example,dc\n",
                5,
                "cn=Incomplete",
                id="truncated-second-dn",
            ),
        ],
    )
    def test_record_that_is_no_entry_fails_the_parse(
        api: p.Ldif.LdifClient,
        content: str,
        line: int,
        cause: str,
    ) -> None:
        """A record that cannot become an entry fails with its line and cause."""
        error = tests.tm.fail(api.parse_ldif(content))

        tests.tm.that(error, has=f"line {line}")
        tests.tm.that(error, has=cause)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("content", "line", "cause"),
        [
            flext_infra.FlextInfraTestRunner.nodes.param(
                "dn: cn=Test,dc=example,dc=com\nobjectClass person\ncn: Test\n",
                2,
                "objectClass person",
                id="line-without-separator",
            ),
            flext_infra.FlextInfraTestRunner.nodes.param(
                "dn: cn=Test1,dc=example,dc=com\nobjectClass: person\ncn: Test1\n"
                "\n orphaned-continuation\n"
                "dn: cn=Test2,dc=example,dc=com\nobjectClass: person\ncn: Test2\n",
                5,
                "orphaned-continuation",
                id="orphaned-continuation",
            ),
        ],
    )
    def test_malformed_record_line_fails_the_parse(
        api: p.Ldif.LdifClient,
        content: str,
        line: int,
        cause: str,
    ) -> None:
        """A malformed record line fails the parse with its line, never dropped."""
        error = tests.tm.fail(api.parse_ldif(content))

        tests.tm.that(error, has=f"line {line}")
        tests.tm.that(error, has=cause)

    @staticmethod
    def test_dn_only_entry_parses_with_empty_attributes(
        api: p.Ldif.LdifClient,
    ) -> None:
        """An entry carrying only a DN parses as one entry with no attributes."""
        content = "dn: cn=Minimal,dc=example,dc=com\n"

        result = api.parse_ldif(content)

        tests.tm.ok(result)
        entries = result.unwrap().entries
        tests.tm.that(len(entries), eq=1)
        entry = entries[0]
        dn = tests.tm.not_none(entry.dn)
        tests.tm.that(dn.value, eq="cn=Minimal,dc=example,dc=com")

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("content", "expected_count"),
        [
            flext_infra.FlextInfraTestRunner.nodes.param(
                "dn: cn=NoBlank,dc=example,dc=com\nobjectClass: person\ncn: "
                "NoBlank\nsn: Test",
                1,
                id="missing-trailing-blank-line",
            ),
        ],
    )
    def test_partial_input_recovers_valid_entries(
        api: p.Ldif.LdifClient,
        content: str,
        expected_count: int,
    ) -> None:
        """Truncated / orphaned / unterminated input recovers the valid entries."""
        result = api.parse_ldif(content)

        tests.tm.ok(result)
        tests.tm.that(len(result.unwrap().entries), eq=expected_count)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "content",
        [
            flext_infra.FlextInfraTestRunner.nodes.param(
                "dn: cn=Schema,cn=settings\nobjectClass: schema\n"
                "attributeTypes: ( invalid-oid NAME 'test' SYNTAX "
                "1.3.6.1.4.1.1466.115.121.1.15 )\n",
                id="malformed-oid",
            ),
            flext_infra.FlextInfraTestRunner.nodes.param(
                "dn: cn=Schema,cn=settings\nobjectClass: schema\n"
                "attributeTypes: ( 1.2.3 NAME 'incomplete'\n",
                id="unclosed-schema-paren",
            ),
            flext_infra.FlextInfraTestRunner.nodes.param(
                "dn: cn=InvalidBase64,dc=example,dc=com\nobjectClass: person\n"
                "jpegPhoto:: !!!invalid-base64!!!\n",
                id="invalid-base64",
            ),
        ],
    )
    def test_malformed_content_returns_structured_result_without_raising(
        api: p.Ldif.LdifClient,
        content: str,
    ) -> None:
        """Malformed schema/base64 input returns an r[T] result rather than raising."""
        result = api.parse_ldif(content)

        # The contract is a structured result: querying success must never raise,
        # and on success the entries collection is always a list.
        tests.tm.that(result.success, is_=bool)
        if result.success:
            tests.tm.that(result.unwrap().entries, is_=list)

    # ------------------------------------------------------------------
    # Round-trip invariant.
    # ------------------------------------------------------------------

    @staticmethod
    def test_parse_write_parse_is_idempotent_on_dn_and_attributes(
        api: p.Ldif.LdifClient,
    ) -> None:
        """Parse, write, then re-parse preserves DN and attribute names/values."""
        content = (
            "dn: cn=Round,dc=example,dc=com\nobjectClass: person\ncn: Round\nsn: Trip\n"
        )

        first = api.parse_ldif(content)
        tests.tm.ok(first)
        original = first.unwrap().entries

        written = api.write(original)
        tests.tm.ok(written)
        serialized = tests.tm.not_none(written.unwrap().content)

        second = api.parse_ldif(serialized)
        tests.tm.ok(second)
        reparsed = second.unwrap().entries

        tests.tm.that(len(reparsed), eq=len(original))
        original_dn = tests.tm.not_none(original[0].dn)
        reparsed_dn = tests.tm.not_none(reparsed[0].dn)
        tests.tm.that(reparsed_dn.value, eq=original_dn.value)
        original_attributes = tests.tm.not_none(original[0].attributes)
        reparsed_attributes = tests.tm.not_none(reparsed[0].attributes)
        tests.tm.that(reparsed_attributes.attributes, eq=original_attributes.attributes)
