"""Parsing never drops or merges a record silently.

A record that cannot become an entry, a record line without a separator and a
second ``dn:`` line inside one record all fail the whole parse with the
physical line number and the cause. The root DSE (empty DN) is an entry,
and no lenient server profile exists to skip records. Every test goes
through the public ``parse_ldif`` facade.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import flext_infra

import tests
from tests import c

if TYPE_CHECKING:
    from collections.abc import Sequence
    from typing import ClassVar


class TestsFlextLdifParseNeverDrops:
    """A malformed record is a positioned parse failure, never a skip."""

    GOOD_RECORD: ClassVar[str] = "dn: cn=b,dc=example\nobjectClass: top\ncn: b\n"
    SERVER_TYPES: ClassVar[Sequence[str]] = (c.Tests.RFC, c.Tests.OID, c.Tests.OUD)
    UTF8_BOM: ClassVar[str] = "\N{ZERO WIDTH NO-BREAK SPACE}"

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "server_type", SERVER_TYPES
    )
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("content", "line", "cause"),
        [
            (f"{GOOD_RECORD}\nobjectClass: top\ncn: a\n", 5, "DN"),
            (f"{UTF8_BOM}dn: cn=a,dc=example\ncn: a\n\n{GOOD_RECORD}", 1, "DN"),
            (f"{GOOD_RECORD}\ndn: not-a-dn\ncn: a\n", 5, "not-a-dn"),
        ],
        ids=["no_dn_line", "bom_before_first_dn", "dn_refused_by_model"],
    )
    def test_record_that_cannot_become_an_entry_fails_the_parse(
        server_type: str,
        content: str,
        line: int,
        cause: str,
    ) -> None:
        """The failure names the record's first line and why it is no entry."""
        error = tests.tm.fail(tests.ldif().parse_ldif(content, server_type=server_type))
        tests.tm.that(error, has=f"line {line}")
        tests.tm.that(error, has=cause)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "server_type", SERVER_TYPES
    )
    def test_record_line_without_separator_fails_the_parse(server_type: str) -> None:
        """A line with no ``:`` is malformed, never ignored."""
        content = (
            f"{TestsFlextLdifParseNeverDrops.GOOD_RECORD}\n"
            "dn: cn=a,dc=example\ncn: a\nbroken line\n"
        )
        result = tests.ldif().parse_ldif(content, server_type=server_type)
        error = tests.tm.fail(result)
        tests.tm.that(error, has="line 7")
        tests.tm.that(error, has="broken line")
        original = tests.tm.instance(result.exception, ValueError)
        tests.tm.that(str(original), has="broken line")
        tests.tm.that(original.__traceback__, none=False)
        tests.tm.that(result.error_code, none=True)
        tests.tm.that(
            (result.error_data or {}).get(c.Ldif.RECORD_LINE_INDEX),
            eq=2,
        )

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "server_type", SERVER_TYPES
    )
    def test_second_dn_line_in_one_record_fails_the_parse(server_type: str) -> None:
        """Two records with no blank line between them are never merged."""
        content = (
            "dn: cn=a,dc=example\nobjectClass: top\ncn: a\n"
            f"{TestsFlextLdifParseNeverDrops.GOOD_RECORD}"
        )
        error = tests.tm.fail(tests.ldif().parse_ldif(content, server_type=server_type))
        tests.tm.that(error, has="line 4")
        tests.tm.that(error, has="cn=b,dc=example")

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "server_type", SERVER_TYPES
    )
    def test_position_is_the_physical_line_after_folded_lines(
        server_type: str,
    ) -> None:
        """Line numbers count physical lines, folded continuations included."""
        content = (
            "dn: cn=a,dc=example\ndescription: folded\n  value\ncn: a\nbroken line\n"
        )
        error = tests.tm.fail(tests.ldif().parse_ldif(content, server_type=server_type))
        tests.tm.that(error, has="line 5")

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "server_type", SERVER_TYPES
    )
    def test_comments_and_version_header_are_not_records(server_type: str) -> None:
        """Comment-only blocks and a commented version header drop no entry."""
        content = (
            "# exported by a directory server\n"
            "version: 1\n"
            "\n"
            "# a comment block on its own\n"
            "\n"
            f"{TestsFlextLdifParseNeverDrops.GOOD_RECORD}"
            "\n"
            "# trailing comment\n"
        )
        entries = tests.tm.ok(
            tests.ldif().parse_ldif(content, server_type=server_type)
        ).entries
        tests.tm.that(
            [entry.dn.value for entry in entries if entry.dn],
            eq=["cn=b,dc=example"],
        )

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "server_type", SERVER_TYPES
    )
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "dn_line", ["dn:", "dn: ", "dn::"]
    )
    def test_root_dse_is_returned_as_an_entry(server_type: str, dn_line: str) -> None:
        """The empty-DN record keeps its tree-wide ACL and is never dropped."""
        content = (
            f"version: 1\n\n{dn_line}\norclaci: access to entry by * (browse)\n\n"
            f"{TestsFlextLdifParseNeverDrops.GOOD_RECORD}"
        )
        response = tests.tm.ok(
            tests.ldif().parse_ldif(content, server_type=server_type)
        )
        dns = [entry.dn_str for entry in response.entries]
        tests.tm.that(dns, eq=["", "cn=b,dc=example"])
        tests.tm.that(
            response.entries[0].attributes_dict["orclaci"],
            eq=["access to entry by * (browse)"],
        )
        tests.tm.that(response.statistics.total_entries, eq=2)
        tests.tm.that(response.statistics.processed_entries, eq=2)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "server_type", ["relaxed", "lenient"]
    )
    def test_lenient_server_profile_does_not_exist(server_type: str) -> None:
        """No server type skips a malformed record; asking for one fails loud."""
        content = (
            f"{TestsFlextLdifParseNeverDrops.GOOD_RECORD}\nobjectClass: top\ncn: a\n"
        )
        error = tests.tm.fail(tests.ldif().parse_ldif(content, server_type=server_type))
        tests.tm.that(error, has=f"Invalid server type: {server_type}")

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "server_type", SERVER_TYPES
    )
    def test_every_rejected_record_is_reported_with_a_balance(
        server_type: str,
    ) -> None:
        """All rejections are listed (line, DN, cause); none hides another."""
        content = (
            "dn: cn=a,dc=example\ncn: a\n\n"
            "objectClass: top\ncn: nodn\n\n"
            "dn: cn=c,dc=example\nbroken line\n\n"
            f"{TestsFlextLdifParseNeverDrops.GOOD_RECORD}"
        )
        result = tests.ldif().parse_ldif(content, server_type=server_type)
        error = tests.tm.fail(result)
        tests.tm.that(error, has="rejected 2 of 4 records (2 entries parsed)")
        expected = [
            "LDIF line 4 | no dn line | No DN found in entry",
            (
                "LDIF line 8 | dn: cn=c,dc=example | Malformed LDIF line "
                "without ':' separator: 'broken line'"
            ),
        ]
        for line in expected:
            tests.tm.that(error, has=line)
        tests.tm.that(
            (result.error_data or {}).get(c.Ldif.REJECTED_RECORDS),
            eq=expected,
        )
        tests.tm.that(result.exception, none=True)
        tests.tm.that(result.error_code, none=True)
        tests.tm.that(
            result.error_data,
            eq={c.Ldif.REJECTED_RECORDS: expected},
        )

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "server_type", SERVER_TYPES
    )
    def test_dn_key_with_surrounding_whitespace_is_reported(server_type: str) -> None:
        """A rejected record's DN line is found even when its key is padded."""
        content = "dn : cn=pad,dc=example\nbroken line\n"
        error = tests.tm.fail(tests.ldif().parse_ldif(content, server_type=server_type))
        tests.tm.that(error, has="LDIF line 2 | dn : cn=pad,dc=example | ")

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "server_type", SERVER_TYPES
    )
    def test_non_ascii_dn_is_written_base64_and_round_trips(server_type: str) -> None:
        """A UTF-8 DN is written as ``dn::`` (RFC 2849) and parses back unchanged."""
        dn = "cn=gilbertojos\N{LATIN SMALL LETTER E WITH ACUTE}.hermann,dc=example"
        parsed = tests.tm.ok(
            tests.ldif().parse_ldif(
                f"dn: {dn}\nobjectClass: top\ncn: x\n", server_type=server_type
            )
        )
        written = tests.tm.ok(
            tests.ldif().write_to_string(parsed.entries, server_type=server_type)
        )
        tests.tm.that(written, has="dn:: ")
        tests.tm.that(written.isascii(), eq=True)
        back = tests.tm.ok(tests.ldif().parse_ldif(written, server_type=server_type))
        parsed_dn = back.entries[0].dn
        tests.tm.that(parsed_dn is not None and parsed_dn.value, eq=dn)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "server_type", SERVER_TYPES
    )
    def test_rejection_balance_preserves_the_first_causal_failure(
        server_type: str,
    ) -> None:
        """Keep every rejection and the first original failure context."""
        content = (
            "dn: cn=a,dc=example\nfirst broken line\n\n"
            "dn: cn=c,dc=example\nsecond broken line\n\n"
            f"{TestsFlextLdifParseNeverDrops.GOOD_RECORD}"
        )
        result = tests.ldif().parse_ldif(content, server_type=server_type)
        error = tests.tm.fail(result)
        expected = [
            (
                "LDIF line 2 | dn: cn=a,dc=example | Malformed LDIF line "
                "without ':' separator: 'first broken line'"
            ),
            (
                "LDIF line 5 | dn: cn=c,dc=example | Malformed LDIF line "
                "without ':' separator: 'second broken line'"
            ),
        ]
        tests.tm.that(
            error,
            eq="\n".join([
                "LDIF parse rejected 2 of 3 records (1 entries parsed)",
                *expected,
            ]),
        )
        original = tests.tm.instance(result.exception, ValueError)
        tests.tm.that(str(original), has="first broken line")
        tests.tm.that(original.__traceback__, none=False)
        tests.tm.that(result.error_code, none=True)
        tests.tm.that(
            result.error_data,
            eq={
                c.Ldif.RECORD_LINE_INDEX: 1,
                c.Ldif.REJECTED_RECORDS: expected,
            },
        )
