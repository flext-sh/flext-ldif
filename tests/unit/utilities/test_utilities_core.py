"""Behavioral tests for the public ``u.Ldif`` utilities contract.

Every test asserts observable public behavior only: return values, ``r[T]``
outcomes for fallible operations, public model state after in-place fixes, and
invariants (round-trip, idempotence, sign symmetry). No private attributes,
internal-collaborator spying, or line-coverage pokes.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import examples
import flext_infra

import tests
from tests import c, t


@flext_infra.FlextInfraTestRunner.nodes.mark.unit
class TestsFlextLdifUtilitiesCore:
    """Public contract of DN, schema, and server-type LDIF utilities."""

    @staticmethod
    def test_example_facade_builds_entry_with_supplied_surname() -> None:
        """The public example facade exposes its shared entry builder."""
        surname = "Example regression surname"
        entry = examples.ExamplesFlextLdifUtilities.create_user_entry(7, sn=surname)

        attributes = tests.tm.not_none(entry.attributes)
        tests.tm.that(attributes["sn"], eq=[surname])

    # ---- DN splitting -------------------------------------------------

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("dn", "expected"),
        [
            (
                "cn=John,ou=Users,dc=example,dc=com",
                ["cn=John", "ou=Users", "dc=example", "dc=com"],
            ),
            (
                "cn=Test\\, User,ou=Users,dc=example,dc=com",
                ["cn=Test\\, User", "ou=Users", "dc=example", "dc=com"],
            ),
            (
                "cn=Test\\, User\\\\More,ou=Users\\, Group,dc=example",
                ["cn=Test\\, User\\\\More", "ou=Users\\, Group", "dc=example"],
            ),
            ("cn=test", ["cn=test"]),
        ],
    )
    def test_split_preserves_escaped_separators(
        dn: str,
        expected: list[str],
    ) -> None:
        """Split keeps escaped commas/backslashes inside their component."""
        tests.tm.that(tests.u.Ldif.split(dn), eq=expected)

    @staticmethod
    def test_split_empty_dn_yields_no_components() -> None:
        """An empty DN string splits into zero components."""
        tests.tm.that(tests.u.Ldif.split(""), empty=True)

    @staticmethod
    def test_dn_model_accepts_escaped_commas() -> None:
        """The DN model preserves an escaped-comma value verbatim."""
        dn = tests.m.Ldif.DN(value="cn=Test\\, User,ou=Users,dc=example,dc=com")
        tests.tm.that(dn.value, eq="cn=Test\\, User,ou=Users,dc=example,dc=com")

    # ---- DN validation ------------------------------------------------

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "dn",
        [
            "cn=John,dc=example,dc=com",
            "ou=Users,dc=example,dc=com",
            "cn=admin,o=example",
            "cn=Test\\, User,dc=example,dc=com",
            "cn=Test\\5CUser,dc=example,dc=com",
            "cn=Test#User,dc=example,dc=com",
            "cn=Test\\2BUser,dc=example,dc=com",
            "cn=Test\\3DUser,dc=example,dc=com",
        ],
    )
    def test_validate_accepts_wellformed_dns(dn: str) -> None:
        """Well-formed DNs (including hex escapes) validate as True."""
        tests.tm.ok(tests.u.Ldif.validate(dn))

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "dn",
        [
            "no_equals_sign",
            "cn=",
            "=value",
            "cn=test,",
            ",cn=test",
            "cn=test,,ou=users",
            "cn=test\\",
            "cn=test\\Z",
            "cn=test\\XY",
        ],
    )
    def test_validate_rejects_malformed_dns(dn: str) -> None:
        """Empty attrs, empty components, and bad escapes validate as False."""
        tests.tm.fail(tests.u.Ldif.validate(dn))

    # ---- DN parsing / comparison -------------------------------------

    @staticmethod
    def test_parse_returns_attribute_value_pairs() -> None:
        """Parse yields ordered (attr, value) pairs for every component."""
        parsed: t.MutableStrPairSequence = tests.tm.ok(
            tests.u.Ldif.parse_definition("cn=John,ou=Users,dc=example"),
        )
        tests.tm.that(
            list(parsed), eq=[("cn", "John"), ("ou", "Users"), ("dc", "example")]
        )

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("bad_dn", "error_fragment"),
        [("", "empty"), ("no_equals", "missing '=' separator")],
    )
    def test_parse_reports_failure_for_malformed_dn(
        bad_dn: str,
        error_fragment: str,
    ) -> None:
        """Parse returns a failure result describing the malformed input."""
        tests.tm.fail(tests.u.Ldif.parse_definition(bad_dn), contains=error_fragment)

    @staticmethod
    def test_compare_dns_reports_failure_when_operand_missing() -> None:
        """compare_dns fails (not silently defaults) when an operand is None."""
        tests.tm.fail(
            tests.u.Ldif.compare_dns(None, "cn=x,dc=y"), contains="must be provided"
        )

    @staticmethod
    def test_compare_dns_is_reflexive() -> None:
        """Comparing a DN to itself yields equality (0)."""
        result: int = tests.tm.ok(
            tests.u.Ldif.compare_dns("cn=John,dc=example", "cn=John,dc=example"),
        )
        tests.tm.that(result, eq=0)

    @staticmethod
    def test_compare_dns_is_case_insensitive_on_equal_values() -> None:
        """DNs differing only by case compare equal."""
        result: int = tests.tm.ok(
            tests.u.Ldif.compare_dns("cn=John,dc=Example", "cn=john,dc=example"),
        )
        tests.tm.that(result, eq=0)

    @staticmethod
    def test_compare_dns_is_antisymmetric() -> None:
        """Swapping arguments flips the sign of the ordering."""
        forward: int = tests.tm.ok(
            tests.u.Ldif.compare_dns("cn=alpha,dc=x", "cn=beta,dc=x")
        )
        backward: int = tests.tm.ok(
            tests.u.Ldif.compare_dns("cn=beta,dc=x", "cn=alpha,dc=x")
        )
        tests.tm.that(forward, eq=-backward)
        tests.tm.ok(forward < 0)

    # ---- DN value escaping -------------------------------------------

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "value",
        ["Test, Value", "plain", "a+b=c", "trailing ", " leading"],
    )
    def test_esc_unesc_roundtrip_is_identity(value: str) -> None:
        """unesc(esc(value)) reconstructs the original value."""
        tests.tm.that(tests.u.Ldif.unesc(tests.u.Ldif.esc(value)), eq=value)

    @staticmethod
    def test_esc_encodes_reserved_comma() -> None:
        """A reserved comma is escaped away so it can't act as a separator."""
        escaped = tests.u.Ldif.esc("Test, Value")
        tests.tm.ok("," not in escaped.replace("\\,", ""))
        tests.tm.that(escaped, eq="Test\\2c Value")

    @staticmethod
    def test_unesc_decodes_escaped_comma() -> None:
        """Unesc turns an escaped comma back into a literal comma."""
        tests.tm.that(tests.u.Ldif.unesc("Test\\,Value"), eq="Test,Value")

    # ---- DN cleaning --------------------------------------------------

    @staticmethod
    def test_clean_dn_removes_padding_around_equals_and_commas() -> None:
        """clean_dn collapses stray whitespace around '=' and separators."""
        cleaned = tests.u.Ldif.clean_dn("  cn = John  ,  ou = Users  ,  dc = example  ")
        tests.tm.ok(" = " not in cleaned)
        tests.tm.ok(" , " not in cleaned)

    @staticmethod
    def test_clean_dn_is_idempotent() -> None:
        """Cleaning an already-clean DN returns it unchanged."""
        once = tests.u.Ldif.clean_dn("  cn = John  ,  ou = Users  ")
        tests.tm.that(tests.u.Ldif.clean_dn(once), eq=once)


@flext_infra.FlextInfraTestRunner.nodes.mark.unit
class TestsFlextLdifUtilitiesObjectClass:
    """Public in-place ObjectClass repair behavior."""

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "kind", ["AUXILIARY", c.Ldif.SchemaKind.AUXILIARY], ids=["text", "enum"]
    )
    def test_fix_missing_sup_sets_top_for_auxiliary_without_sup(
        kind: str,
    ) -> None:
        """An AUXILIARY class lacking SUP gains the 'top' superior."""
        oc = tests.m.Ldif.SchemaObjectClass(
            oid="1.2.3.4",
            name="orcldasattrcategory",
            kind=kind,
            sup=None,
        )
        tests.u.Ldif.fix_missing_sup(oc)
        tests.tm.that(oc.sup, eq="top")

    @staticmethod
    def test_fix_missing_sup_preserves_existing_sup() -> None:
        """An AUXILIARY class that already has a SUP is left untouched."""
        oc = tests.m.Ldif.SchemaObjectClass(
            oid="1.2.3.4.5",
            name="testAuxiliary",
            kind=c.Ldif.SchemaKind.AUXILIARY,
            sup="top",
        )
        tests.u.Ldif.fix_missing_sup(oc)
        tests.tm.that(oc.sup, eq="top")

    @staticmethod
    def test_fix_missing_sup_ignores_structural_classes() -> None:
        """STRUCTURAL classes are not given a synthetic SUP."""
        oc = tests.m.Ldif.SchemaObjectClass(
            oid="1.2.3.4.6",
            name="testStructural",
            kind=c.Ldif.SchemaKind.STRUCTURAL,
            sup=None,
        )
        tests.u.Ldif.fix_missing_sup(oc)
        tests.tm.that(oc.sup, none=True)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("start_kind", "sup", "expected_kind"),
        [
            (
                c.Ldif.SchemaKind.AUXILIARY,
                "orclpwdverifierprofile",
                c.Ldif.SchemaKind.STRUCTURAL,
            ),
            (
                c.Ldif.SchemaKind.STRUCTURAL,
                "javanamingref",
                c.Ldif.SchemaKind.AUXILIARY,
            ),
        ],
    )
    def test_fix_kind_mismatch_aligns_kind_to_superior(
        start_kind: c.Ldif.SchemaKind,
        sup: str,
        expected_kind: c.Ldif.SchemaKind,
    ) -> None:
        """Kind is corrected to match the kind of its declared superior."""
        oc = tests.m.Ldif.SchemaObjectClass(
            oid="1.2.3.4.9",
            name="testClass",
            kind=start_kind,
            sup=sup,
        )
        tests.u.Ldif.fix_kind_mismatch(oc)
        tests.tm.that(oc.kind, eq=expected_kind)

    # ---- Attribute-name normalization --------------------------------


class TestsFlextLdifUtilitiesCoreSchemaAndLdif:
    """Schema normalization and LDIF line behavior."""

    @staticmethod
    def test_normalize_name_strips_binary_suffix_and_normalizes_separators() -> None:
        """normalize_name drops ';binary' and canonicalizes underscores."""
        tests.tm.that(
            tests.u.Ldif.normalize_name("testAttr_name;binary"), eq="testAttr-name"
        )

    @staticmethod
    def test_normalize_name_applies_custom_char_replacements() -> None:
        """Custom char replacements are honored."""
        tests.tm.that(
            tests.u.Ldif.normalize_name("test_attr_name", char_replacements={"_": "-"}),
            eq="test-attr-name",
        )

    @staticmethod
    def test_normalize_name_passes_none_through() -> None:
        """A None name normalizes to None."""
        tests.tm.that(tests.u.Ldif.normalize_name(None), none=True)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("equality", "substr", "expected"),
        [
            (None, None, (None, None)),
            ("caseIgnoreMatch", None, ("caseIgnoreMatch", None)),
            (
                "caseIgnoreMatch",
                "caseIgnoreSubstringsMatch",
                ("caseIgnoreMatch", "caseIgnoreSubstringsMatch"),
            ),
        ],
    )
    def test_normalize_matching_rules_returns_equality_substr_pair(
        equality: str | None,
        substr: str | None,
        expected: tuple[str | None, str | None],
    ) -> None:
        """Matching-rule normalization returns an (equality, substr) pair."""
        tests.tm.that(
            tests.u.Ldif.normalize_matching_rules(equality, substr), eq=expected
        )

    # ---- Schema extension extraction ---------------------------------

    @staticmethod
    def test_extract_extensions_empty_definition_yields_none() -> None:
        """An empty schema definition exposes no extensions."""
        tests.tm.that(tests.u.Ldif.extract_extensions(""), empty=True)

    @staticmethod
    def test_extract_extensions_captures_x_prefixed_extensions() -> None:
        """X- prefixed extension values are captured under their key."""
        result = tests.u.Ldif.extract_extensions(
            "( 1.2.3 NAME 'test' X-CUSTOM 'value' X-OTHER 'data' )",
        )
        tests.tm.that(result.get("X-CUSTOM"), eq=["value"])
        tests.tm.that(result.get("X-OTHER"), eq=["data"])

    @staticmethod
    def test_extract_extensions_captures_desc() -> None:
        """A DESC clause is exposed as its own extension key."""
        result = tests.u.Ldif.extract_extensions(
            "( 1.2.3 NAME 'test' DESC 'Test attribute' )",
        )
        tests.tm.that(result.get("DESC"), eq=["Test attribute"])

    @staticmethod
    def test_unfold_lines_joins_rfc2849_continuations() -> None:
        """A space-prefixed continuation line is folded back onto its base."""
        result = tests.u.Ldif.unfold_lines(
            "dn: cn=verylongname\n withfoldedcontinuation,dc=example,dc=com\n",
        )
        tests.tm.that(
            any("verylongnamewithfoldedcontinuation" in line for line in result),
            eq=True,
        )

    # ---- Server-type operations --------------------------------------

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("raw", "expected"),
        [("oracle_oid", "oid"), ("rfc", "rfc")],
    )
    def test_normalize_server_type_maps_aliases_to_canonical(
        raw: str,
        expected: str,
    ) -> None:
        """Vendor aliases normalize to their canonical server type."""
        tests.tm.that(tests.u.Ldif.normalize_server_type(raw), eq=expected)

    @staticmethod
    def test_matches_recognizes_allowed_server_type() -> None:
        """Matches is True only when the type is among the allowed set."""
        tests.tm.ok(tests.u.Ldif.matches("oid", "oid", "oud"))
        tests.tm.fail(tests.u.Ldif.matches("ad", "oid", "oud"))

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("server_type", "flag", "expected"),
        [
            ("openldap", "requires_binary_option", True),
            ("openldap", "requires_objectclass", False),
            ("novell_edirectory", "requires_objectclass", True),
            ("novell_edirectory", "requires_naming_attr", False),
            (c.Ldif.ServerTypes.DS389, "requires_objectclass", True),
            (c.Ldif.ServerTypes.DS389, "requires_binary_option", False),
        ],
    )
    def test_validation_rule_flags_derive_from_server_capabilities(
        server_type: str | c.Ldif.ServerTypes,
        flag: str,
        *,
        expected: bool,
    ) -> None:
        """Validation flags reflect each server type's declared capabilities."""
        tests.tm.that(
            tests.u.Ldif.validation_rule_flags(server_type).model_dump()[flag],
            eq=expected,
        )
