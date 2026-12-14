"""Behavioral tests for LDIF schema normalization helpers.

Exercises the public normalization contract exposed through ``u.Ldif``:
``normalize_name``, ``normalize_matching_rules`` and ``normalize_syntax_oid``.
Every assertion targets an observable return value of a pure function -- no
private state, no collaborator spying, no patching of the unit under test.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import MutableMapping

import flext_infra

import tests


class TestsFlextLdifSchemaTransformer:
    """Contract of the schema normalization helpers via public API."""

    # ------------------------------------------------------------------
    # normalize_name
    # ------------------------------------------------------------------

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("name_value", "suffixes", "replacements", "expected"),
        [
            ("userCertificate;binary", [";binary"], None, "userCertificate"),
            ("oracle_oid_attribute", None, {"_": "-"}, "oracle-oid-attribute"),
            (
                "oracle_certificate;binary",
                [";binary"],
                {"_": "-"},
                "oracle-certificate",
            ),
            ("cn", [";binary"], {"_": "-"}, "cn"),
            ("a_b_c", None, {"_": "."}, "a.b.c"),
            ("keep;binary;binary", [";binary"], None, "keep"),
        ],
    )
    def test_normalize_name_applies_suffix_and_char_rules(
        name_value: str,
        suffixes: list[str] | None,
        replacements: MutableMapping[str, str] | None,
        expected: str,
    ) -> None:
        """Configured suffixes and char replacements produce the RFC name."""
        result = tests.u.Ldif.normalize_name(
            name_value,
            suffixes_to_remove=suffixes,
            char_replacements=replacements,
        )
        tests.tm.that(result, eq=expected)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("name_value", "expected"),
        [
            ("userCertificate;binary", "userCertificate"),
            ("oracle_oid", "oracle-oid"),
            ("oracle_cert;binary", "oracle-cert"),
            ("cn", "cn"),
        ],
    )
    def test_normalize_name_defaults_strip_binary_and_underscore(
        name_value: str,
        expected: str,
    ) -> None:
        """With no config, defaults strip ``;binary`` and map ``_`` to ``-``."""
        result = tests.u.Ldif.normalize_name(name_value)
        tests.tm.that(result, eq=expected)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize("empty", ["", None])
    def test_normalize_name_returns_falsy_input_unchanged(
        empty: str | None,
    ) -> None:
        """Empty string and None are returned as-is (no transformation)."""
        result = tests.u.Ldif.normalize_name(empty)
        tests.tm.that(result, eq=empty)

    @staticmethod
    def test_normalize_name_is_idempotent() -> None:
        """Re-normalizing an already-normalized name is a fixed point."""
        once = tests.u.Ldif.normalize_name("oracle_cert;binary")
        twice = tests.u.Ldif.normalize_name(once)
        tests.tm.that(once, eq="oracle-cert")
        tests.tm.that(twice, eq="oracle-cert")

    @staticmethod
    def test_normalize_name_without_matches_preserves_identity() -> None:
        """A name with no suffix/char hits comes back byte-identical."""
        result = tests.u.Ldif.normalize_name(
            "plainName",
            suffixes_to_remove=[";binary"],
            char_replacements={"_": "-"},
        )
        tests.tm.that(result, eq="plainName")

    # ------------------------------------------------------------------
    # normalize_matching_rules
    # ------------------------------------------------------------------

    @staticmethod
    def test_matching_rules_moves_substr_rule_out_of_equality() -> None:
        """A SUBSTR rule mistakenly in EQUALITY is relocated to SUBSTR."""
        equality, substr = tests.u.Ldif.normalize_matching_rules(
            "caseIgnoreSubstringsMatch",
            None,
            substr_rules_in_equality={"caseIgnoreSubstringsMatch": "caseIgnoreMatch"},
        )
        tests.tm.that(equality, eq="caseIgnoreMatch")
        tests.tm.that(substr, eq="caseIgnoreSubstringsMatch")

    @staticmethod
    def test_matching_rules_normalizes_relocated_substr_value() -> None:
        """Relocated SUBSTR value is canonicalized via normalized_substr_values."""
        equality, substr = tests.u.Ldif.normalize_matching_rules(
            "caseIgnoreSubStringsMatch",
            None,
            normalized_substr_values={
                "caseIgnoreSubStringsMatch": "caseIgnoreSubstringsMatch",
            },
            substr_rules_in_equality={"caseIgnoreSubStringsMatch": "caseIgnoreMatch"},
        )
        tests.tm.that(equality, eq="caseIgnoreMatch")
        tests.tm.that(substr, eq="caseIgnoreSubstringsMatch")

    @staticmethod
    def test_matching_rules_applies_equality_replacement() -> None:
        """Server-specific EQUALITY replacements map to the RFC rule."""
        equality, substr = tests.u.Ldif.normalize_matching_rules(
            "accessDirectiveMatch",
            None,
            replacements={"accessDirectiveMatch": "caseIgnoreMatch"},
        )
        tests.tm.that(equality, eq="caseIgnoreMatch")
        tests.tm.that(substr, none=True)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("equality", "substr", "exp_equality", "exp_substr"),
        [
            ("caseIgnoreMatch", None, "caseIgnoreMatch", None),
            (
                "caseIgnoreMatch",
                "caseIgnoreSubstringsMatch",
                "caseIgnoreMatch",
                "caseIgnoreSubstringsMatch",
            ),
            (None, None, None, None),
        ],
    )
    def test_matching_rules_passthrough_without_config(
        equality: str | None,
        substr: str | None,
        exp_equality: str | None,
        exp_substr: str | None,
    ) -> None:
        """Without config maps, EQUALITY/SUBSTR pass through untouched."""
        result_equality, result_substr = tests.u.Ldif.normalize_matching_rules(
            equality,
            substr,
        )
        tests.tm.that(result_equality, eq=exp_equality)
        tests.tm.that(result_substr, eq=exp_substr)

    @staticmethod
    def test_matching_rules_replacement_ignores_unlisted_rule() -> None:
        """A replacement map that lacks the rule leaves EQUALITY unchanged."""
        equality, substr = tests.u.Ldif.normalize_matching_rules(
            "distinguishedNameMatch",
            None,
            replacements={"accessDirectiveMatch": "caseIgnoreMatch"},
        )
        tests.tm.that(equality, eq="distinguishedNameMatch")
        tests.tm.that(substr, none=True)

    @staticmethod
    def test_matching_rules_preserves_existing_substr() -> None:
        """An already-present SUBSTR rule is never dropped."""
        equality, substr = tests.u.Ldif.normalize_matching_rules(
            "caseIgnoreMatch",
            "caseIgnoreSubstringsMatch",
        )
        tests.tm.that(equality, eq="caseIgnoreMatch")
        tests.tm.that(substr, eq="caseIgnoreSubstringsMatch")

    # ------------------------------------------------------------------
    # normalize_syntax_oid
    # ------------------------------------------------------------------

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("syntax", "replacements", "expected"),
        [
            ("'1.3.6.1.4.1.1466.115.121.1.15'", None, "1.3.6.1.4.1.1466.115.121.1.15"),
            (
                "1.3.6.1.4.1.1466.115.121.1.1",
                {"1.3.6.1.4.1.1466.115.121.1.1": "1.3.6.1.4.1.1466.115.121.1.15"},
                "1.3.6.1.4.1.1466.115.121.1.15",
            ),
            ("1.3.6.1.4.1.1466.115.121.1.15", None, "1.3.6.1.4.1.1466.115.121.1.15"),
            (
                "'1.3.6.1.4.1.1466.115.121.1.1'",
                {"1.3.6.1.4.1.1466.115.121.1.1": "1.3.6.1.4.1.1466.115.121.1.15"},
                "1.3.6.1.4.1.1466.115.121.1.15",
            ),
        ],
    )
    def test_syntax_oid_strips_quotes_then_applies_replacements(
        syntax: str,
        replacements: MutableMapping[str, str] | None,
        expected: str,
    ) -> None:
        """Surrounding quotes are removed, then replacement mapping is applied."""
        result = tests.u.Ldif.normalize_syntax_oid(syntax, replacements=replacements)
        tests.tm.that(result, eq=expected)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize("empty", ["", None])
    def test_syntax_oid_returns_falsy_input_unchanged(empty: str | None) -> None:
        """Empty string and None are returned unchanged."""
        result = tests.u.Ldif.normalize_syntax_oid(empty)
        tests.tm.that(result, eq=empty)

    @staticmethod
    def test_syntax_oid_leaves_one_sided_quote_intact() -> None:
        """Only a fully quote-wrapped OID is unquoted; a lone quote stays."""
        result = tests.u.Ldif.normalize_syntax_oid("'1.3.6.1.4.1.1466.115.121.1.15")
        tests.tm.that(result, eq="'1.3.6.1.4.1.1466.115.121.1.15")

    @staticmethod
    def test_syntax_oid_is_idempotent() -> None:
        """Normalizing an already-clean OID is a fixed point."""
        once = tests.u.Ldif.normalize_syntax_oid("'1.3.6.1.4.1.1466.115.121.1.15'")
        twice = tests.u.Ldif.normalize_syntax_oid(once)
        tests.tm.that(once, eq="1.3.6.1.4.1.1466.115.121.1.15")
        tests.tm.that(twice, eq="1.3.6.1.4.1.1466.115.121.1.15")
