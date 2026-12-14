"""Unit tests for parser service branch coverage.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4

import tests
from tests import p


class TestsFlextLdifParserService:
    """Cover parser service error and path-resolution branches."""

    @staticmethod
    def test_parse_modify_preserves_values_and_empty_deletion(
        api: p.Ldif.LdifClient,
    ) -> None:
        """The public parser returns usable models for each modify block."""
        content = (
            "dn: cn=policy,dc=example,dc=invalid\n"
            "changetype: modify\n"
            "replace: description\n"
            "description: historical policy\n-\n"
            "delete: aci\n-\n"
        )
        parsed = tests.tm.ok(api.parse_ldif(content, server_type=tests.c.Tests.OUD))
        tests.tm.that(parsed.entries, length=1)
        operations = parsed.entries[0].change_operations
        tests.tm.that(operations, length=2)
        tests.tm.that(operations[0], is_=tests.m.Ldif.ChangeOperation)
        tests.tm.that(operations[0].operation, eq=tests.c.Ldif.ChangeOperation.REPLACE)
        tests.tm.that(operations[0].attribute, eq="description")
        tests.tm.that(
            [value.value for value in operations[0].values],
            eq=["historical policy"],
        )
        tests.tm.that(operations[1], is_=tests.m.Ldif.ChangeOperation)
        tests.tm.that(operations[1].operation, eq=tests.c.Ldif.ChangeOperation.DELETE)
        tests.tm.that(operations[1].attribute, eq="aci")
        tests.tm.that(operations[1].values, length=0)

    @staticmethod
    def test_parse_ldif_from_path_uses_file_flow(
        api: p.Ldif.LdifClient,
        tmp_path: Path,
    ) -> None:
        """Test parse ldif from path uses file flow."""
        fixture_file = tmp_path / tests.c.Tests.PARSER_PATH_FLOW_FILENAME
        fixture_file.write_text(tests.c.Tests.RFC_SAMPLE_LDIF_BASIC, encoding="utf-8")

        result = api.parse_ldif(fixture_file, server_type=tests.c.Tests.RFC)
        parsed: p.Ldif.ParseResponse = tests.u.Tests.assert_success(result)

        tests.tm.that(parsed, is_=tests.m.Ldif.ParseResponse)
        tests.tm.ok(len(parsed.entries) > 0)

    @staticmethod
    def test_parse_ldif_file_resolves_relative_path_from_src_root(
        api: p.Ldif.LdifClient,
    ) -> None:
        """Test parse ldif file resolves relative path from src root."""
        project_root = Path(__file__).resolve().parents[3]
        src_root = project_root / "src"
        temp_name = f"{tests.c.Tests.PARSER_RELATIVE_PREFIX}_{uuid4().hex}.ldif"
        src_file = src_root / temp_name
        src_file.write_text(tests.c.Tests.RFC_SAMPLE_LDIF_BASIC, encoding="utf-8")

        try:
            result = api.parse_ldif_file(src_file, server_type=tests.c.Tests.RFC)
        finally:
            src_file.unlink(missing_ok=True)

        parsed = tests.u.Tests.assert_success(result)
        tests.tm.ok(len(parsed.entries) > 0)

    @staticmethod
    def test_parse_ldif_file_returns_failure_when_path_is_missing(
        api: p.Ldif.LdifClient,
    ) -> None:
        """Test parse ldif file returns failure when path is missing."""
        missing_path = Path(f"{tests.c.Tests.PARSER_MISSING_PREFIX}_{uuid4().hex}.ldif")

        result = api.parse_ldif_file(missing_path, server_type=tests.c.Tests.RFC)

        tests.tm.fail(result, has="File not found")

    @staticmethod
    def test_parse_ldif_file_returns_failure_when_decode_fails(
        api: p.Ldif.LdifClient,
        tmp_path: Path,
    ) -> None:
        """Test parse ldif file returns failure when decode fails."""
        invalid_utf8_path = tmp_path / tests.c.Tests.PARSER_INVALID_UTF8_FILENAME
        invalid_utf8_path.write_bytes(tests.c.Tests.WRITER_INVALID_UTF8_BYTES)

        result = api.parse_ldif_file(
            invalid_utf8_path,
            server_type=tests.c.Tests.RFC,
            encoding="utf-8",
        )

        tests.tm.fail(result, has="utf-8")

    @staticmethod
    def test_parse_string_returns_failure_for_unknown_server_type(
        api: p.Ldif.LdifClient,
    ) -> None:
        """Test parse string returns failure for unknown server type."""
        result = api.parse_string(
            tests.c.Tests.RFC_SAMPLE_LDIF_BASIC,
            server_type=f"{tests.c.Tests.PARSER_UNKNOWN_PREFIX}_{uuid4().hex}",
        )

        tests.tm.fail(result, has="Invalid server type")
