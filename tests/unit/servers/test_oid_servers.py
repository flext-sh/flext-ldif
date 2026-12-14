"""Behavioral tests for the OID (Oracle Internet Directory) schema server.

Asserts observable public contract only: values returned by
``resolve_schema_server`` and the ``r[T]`` outcomes of ``parse_attribute`` /
``parse_objectclass`` / ``write_attribute`` / ``write_objectclass``. No private
attribute access, no internal-collaborator spying, no patching of the unit
under test.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import flext_infra

import flext_ldif
import tests
from tests import c, p

_SYNTAX_NORMALIZATION_CASES: tuple[tuple[str, str, str], ...] = (
    (
        (
            "( 2.16.840.1.113894.1.1.1 NAME 'orclIsEnabled' "
            "SYNTAX 1.3.6.1.4.1.1466.115.121.1.1 SINGLE-VALUE )"
        ),
        "1.3.6.1.4.1.1466.115.121.1.15",
        "boolean-syntax-normalized-to-directorystring",
    ),
    (
        (
            "( 2.16.840.1.113894.1.1.2 NAME 'orclDirString' "
            "SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )"
        ),
        "1.3.6.1.4.1.1466.115.121.1.15",
        "rfc-syntax-preserved",
    ),
)

_SUPERIOR_NORMALIZATION_CASES: tuple[tuple[str, str, str], ...] = (
    (
        (
            "( 2.16.840.1.113894.1.2.64 NAME 'orclReferenceObject' "
            "SUP 'top' STRUCTURAL MAY ( orclOwnerGUID $ seeAlso ) )"
        ),
        "top",
        "quoted-sup-top",
    ),
    (
        (
            "( 2.16.840.1.113894.1.2.50 NAME 'orclParenSup' "
            "SUP ( top ) STRUCTURAL MAY ( cn ) )"
        ),
        "top",
        "parenthesized-sup",
    ),
)


class TestsFlextLdifOidServers:
    """Public-contract behavior of the OID schema server."""

    @flext_infra.FlextInfraTestRunner.nodes.fixture
    @staticmethod
    def schema() -> p.Ldif.SchemaServer:
        """Resolve the OID schema server through the public registry.

        Returns:
            The resulting ``p.Ldif.SchemaServer``.

        """
        resolved = flext_ldif.FlextLdif().resolve_schema_server("oid")
        tests.tm.ok(resolved)
        return resolved.value

    @staticmethod
    def test_resolve_unknown_server_type_returns_failure() -> None:
        """An unknown server type fails instead of fabricating a server."""
        tests.tm.fail(flext_ldif.FlextLdif().resolve_schema_server("does-not-exist"))

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("attr_def", "expected_syntax"),
        [
            flext_infra.FlextInfraTestRunner.nodes.param(*tc[:2], id=tc[2])
            for tc in _SYNTAX_NORMALIZATION_CASES
        ],
    )
    def test_parse_attribute_normalizes_syntax_oid(
        schema: p.Ldif.SchemaServer,
        attr_def: str,
        expected_syntax: str,
    ) -> None:
        """OID-specific syntax OIDs normalize to their RFC equivalent."""
        result = schema.parse_attribute(attr_def)
        tests.tm.ok(result)
        tests.tm.that(str(result.unwrap().syntax), eq=expected_syntax)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("equality_in", "expected_equality"),
        [
            flext_infra.FlextInfraTestRunner.nodes.param(
                "caseIgnoreSubstringsMatch",
                "caseIgnoreMatch",
                id="substrings-equality-normalized",
            ),
            flext_infra.FlextInfraTestRunner.nodes.param(
                "accessDirectiveMatch",
                "caseIgnoreMatch",
                id="oid-access-directive-normalized",
            ),
            flext_infra.FlextInfraTestRunner.nodes.param(
                "distinguishedNAMEMatch",
                "distinguishedNameMatch",
                id="dn-case-variant-normalized",
            ),
        ],
    )
    def test_parse_attribute_normalizes_equality_matching_rule(
        schema: p.Ldif.SchemaServer,
        equality_in: str,
        expected_equality: str,
    ) -> None:
        """OID equality matching-rule variants normalize to RFC rule names."""
        attr_def = (
            f"( 2.16.840.1.113894.1.1.327 NAME 'orclAttr' "
            f"EQUALITY {equality_in} "
            f"SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )"
        )
        result = schema.parse_attribute(attr_def)
        tests.tm.ok(result)
        tests.tm.that(result.unwrap().equality, eq=expected_equality)

    @staticmethod
    def test_parse_attribute_derives_substr_from_substrings_rule(
        schema: p.Ldif.SchemaServer,
    ) -> None:
        """A substrings equality rule populates the public substr field."""
        attr_def = (
            "( 2.16.840.1.113894.1.1.327 NAME 'orclDASUIType' "
            "DESC 'UI type via DAS' EQUALITY caseIgnoreSubstringsMatch "
            "SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 SINGLE-VALUE "
            "USAGE userApplications )"
        )
        result = schema.parse_attribute(attr_def)
        tests.tm.ok(result)
        attr = result.unwrap()
        tests.tm.that(attr.equality, eq="caseIgnoreMatch")
        tests.tm.that(attr.substr, eq="caseIgnoreSubstringsMatch")

    @staticmethod
    def test_parse_attribute_exposes_public_identity_fields(
        schema: p.Ldif.SchemaServer,
    ) -> None:
        """Parsed attribute exposes name, oid, and flags via the public model."""
        attr_def = (
            "( 2.16.840.1.113894.1.1.327 NAME 'orclDASUIType' "
            "SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 SINGLE-VALUE )"
        )
        attr = schema.parse_attribute(attr_def).unwrap()
        tests.tm.that(attr.name, eq="orclDASUIType")
        tests.tm.that(attr.oid, eq="2.16.840.1.113894.1.1.327")
        tests.tm.ok(attr.single_value)

    @staticmethod
    def test_parse_attribute_preserves_oid_definition_and_source(
        schema: p.Ldif.SchemaServer,
    ) -> None:
        """OID normalization keeps the original definition and its formatting."""
        definition = (
            "( 2.16.840.1.113894.1.1.327  NAME 'orclDASUIType' "
            "DESC 'UI type via DAS' EQUALITY caseIgnoreSubstringsMatch "
            "SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 SINGLE-VALUE )"
        )
        attribute = schema.parse_attribute(definition).unwrap()
        metadata = tests.tm.not_none(attribute.metadata)
        details = tests.tm.not_none(metadata.schema_format_details)
        tests.tm.that(details.original_string_complete, eq=definition)
        tests.tm.that(metadata.extensions[c.Ldif.SCHEMA_SOURCE_SERVER], eq="oid")
        tests.tm.that(
            metadata.extensions[c.Ldif.SCHEMA_ORIGINAL_STRING_COMPLETE],
            eq=definition,
        )
        tests.tm.that(attribute.equality, eq="caseIgnoreMatch")

    @staticmethod
    def test_parse_attribute_without_oid_fails_with_error_message(
        schema: p.Ldif.SchemaServer,
    ) -> None:
        """A definition lacking an OID yields a failed result, not a success."""
        result = schema.parse_attribute("garbage not valid")
        tests.tm.fail(result.success)
        tests.tm.not_none(result.error)
        tests.tm.that(result.error, has="OID")

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("oc_def", "expected_sup"),
        [
            flext_infra.FlextInfraTestRunner.nodes.param(*tc[:2], id=tc[2])
            for tc in _SUPERIOR_NORMALIZATION_CASES
        ],
    )
    def test_parse_objectclass_normalizes_superior(
        schema: p.Ldif.SchemaServer,
        oc_def: str,
        expected_sup: str,
    ) -> None:
        """Quoted and parenthesized SUP forms both resolve to a bare superior."""
        result = schema.parse_objectclass(oc_def)
        tests.tm.ok(result)
        tests.tm.that(result.unwrap().sup, eq=expected_sup)

    @staticmethod
    def test_parse_objectclass_normalizes_auxiliary_typo(
        schema: p.Ldif.SchemaServer,
    ) -> None:
        """The OID 'AUXILLARY' typo normalizes to the RFC AUXILIARY kind."""
        oc_def = (
            "( 2.16.840.1.113894.1.2.99 NAME 'orclTestAux' "
            "SUP top AUXILLARY MAY ( cn ) )"
        )
        result = schema.parse_objectclass(oc_def)
        tests.tm.ok(result)
        tests.tm.that(result.unwrap().kind, eq="AUXILIARY")

    @staticmethod
    def test_write_attribute_round_trip_preserves_matching_rule_text(
        schema: p.Ldif.SchemaServer,
    ) -> None:
        """Same-server round-trip preserves the original matching-rule text."""
        attr_def = (
            "( 2.16.840.1.113894.1.1.327 NAME 'orclDASUIType' "
            "EQUALITY caseIgnoreSubstringsMatch "
            "SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 SINGLE-VALUE )"
        )
        parsed = schema.parse_attribute(attr_def)
        tests.tm.ok(parsed)
        written = schema.write_attribute(parsed.unwrap())
        tests.tm.ok(written)
        tests.tm.that(written.unwrap(), has="EQUALITY caseIgnoreSubstringsMatch")

    @staticmethod
    def test_write_objectclass_round_trip_preserves_identity(
        schema: p.Ldif.SchemaServer,
    ) -> None:
        """Objectclass round-trip preserves name and superior in the output."""
        oc_def = (
            "( 2.16.840.1.113894.1.2.64 NAME 'orclReferenceObject' "
            "SUP top STRUCTURAL MAY ( cn ) )"
        )
        parsed = schema.parse_objectclass(oc_def)
        tests.tm.ok(parsed)
        written = schema.write_objectclass(parsed.unwrap())
        tests.tm.ok(written)
        rendered = written.unwrap()
        tests.tm.that(rendered, has="NAME 'orclReferenceObject'")
        tests.tm.that(rendered, has="SUP top")
