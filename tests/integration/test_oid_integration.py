"""Behavioral integration tests for OID (Oracle Internet Directory) LDIF.

Exercises the public LDIF client contract against real OID fixtures:
- Parsing OID schema/entry fixtures returns a successful ``r[ParseResponse]``.
- Oracle-specific schema definitions and operational attributes survive parsing.
- A parse -> write -> parse round-trip preserves entry count, DNs and ACL values.

All assertions target observable public behaviour (returned models, their
public fields and computed accessors) — never private state or collaborators.

Copyright (c) 2025 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT

"""

from __future__ import annotations

from typing import TYPE_CHECKING

import flext_infra

import tests
from tests import p, t

if TYPE_CHECKING:
    from collections.abc import Sequence


ORACLE_OID_PREFIX = "2.16.840.1.113894"


class TestsFlextLdifOidIntegration:
    """Behavioral contract tests for OID LDIF parsing and round-trip.

    Uses shared fixtures (``api``, ``oid_schema_fixture``,
    ``oid_integration_fixture``) declared in ``tests/unit/fixtures.py``.
    """

    @staticmethod
    def _entries(api: p.Ldif.LdifClient, content: str) -> Sequence[p.Ldif.Entry]:
        """Parse ``content`` through the public client and return its entries.

        Returns:
            The resulting ``Sequence[p.Ldif.Entry]``.

        """
        response: p.Ldif.ParseResponse = tests.u.Tests.assert_success(
            api.parse_ldif(content),
            error_msg="OID fixture parsing failed",
        )
        return response.entries

    @staticmethod
    def _schema_definitions(
        entry: p.Ldif.Entry,
        attribute_name: str,
    ) -> Sequence[str]:
        """Return the raw schema definition strings for ``attribute_name``.

        Reads through the public ``attributes_dict`` protocol accessor, which
        is case-preserving; the RFC schema keys are camelCase.
        """
        attrs: t.MutableStrSequenceMapping = entry.attributes_dict
        return attrs.get(attribute_name, [])

    @staticmethod
    def _attribute_value_count(entry: p.Ldif.Entry, attribute_name: str) -> int:
        """Count values held under ``attribute_name`` via the public contract.

        Returns:
            The resulting ``int``.

        """
        return len(entry.attributes_dict.get(attribute_name, []))

    @classmethod
    def _roundtrip(
        cls,
        api: p.Ldif.LdifClient,
        entries: Sequence[p.Ldif.Entry],
    ) -> Sequence[p.Ldif.Entry]:
        """Write ``entries`` and re-parse the produced LDIF text.

        Returns:
            The resulting ``Sequence[p.Ldif.Entry]``.

        """
        written: p.Ldif.WriteResponse = tests.u.Tests.assert_success(
            api.write(list(entries)),
            error_msg="writing OID entries failed",
        )
        content = tests.tm.not_none(written.content)
        return cls._entries(api, content)

    # ----------------------------------------------------------------- schema

    def test_parse_schema_fixture_yields_entries_with_dns(
        self,
        api: p.Ldif.LdifClient,
        oid_schema_fixture: str,
    ) -> None:
        """Parsing the OID schema returns entries, each exposing a DN."""
        entries = self._entries(api, oid_schema_fixture)

        tests.tm.ok(bool(entries), msg="OID schema produced no entries")
        tests.tm.ok(
            all(entry.dn_str for entry in entries),
            msg="every parsed schema entry must expose a non-empty DN",
        )

    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "definition_attr",
        ["attributeTypes", "objectClasses"],
        ids=["attribute-types", "object-classes"],
    )
    def test_oracle_definitions_detected_in_parsed_schema(
        self,
        api: p.Ldif.LdifClient,
        oid_schema_fixture: str,
        definition_attr: str,
    ) -> None:
        """Oracle-namespaced schema definitions are present after parsing.

        Stronger than a mere ``>= 0`` smoke check: the OID schema fixture is
        Oracle's own, so at least one definition must carry the Oracle OID arc.

        """
        entries = self._entries(api, oid_schema_fixture)
        schema_entry = entries[0]

        definitions = self._schema_definitions(schema_entry, definition_attr)
        oracle_definitions = [
            definition for definition in definitions if ORACLE_OID_PREFIX in definition
        ]

        if not oracle_definitions:
            msg = f"no Oracle {definition_attr} (OID {ORACLE_OID_PREFIX}.*) parsed"
            tests.tm.reject(msg)

    # ------------------------------------------------------------- entry data

    def test_parse_integration_fixture_yields_full_dataset(
        self,
        api: p.Ldif.LdifClient,
        oid_integration_fixture: str,
    ) -> None:
        """The integration fixture parses into a large, real dataset."""
        entries = self._entries(api, oid_integration_fixture)

        min_expected_entries = 100
        if len(entries) <= min_expected_entries:
            msg = f"expected > {min_expected_entries} entries, got {len(entries)}"
            tests.tm.reject(msg)

    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "attribute_name",
        ["orclaci", "orclentrylevelaci", "orclisenabled", "orclpassword"],
        ids=["acl", "entry-level-acl", "is-enabled", "password"],
    )
    def test_oracle_attribute_preserved_in_parsing(
        self,
        api: p.Ldif.LdifClient,
        oid_integration_fixture: str,
        attribute_name: str,
    ) -> None:
        """Oracle-specific attributes survive parsing on at least one entry."""
        entries = self._entries(api, oid_integration_fixture)

        entries_with_attribute = sum(
            1 for entry in entries if attribute_name in entry.attributes_dict
        )

        if entries_with_attribute <= 0:
            msg = f"no parsed entry carries the {attribute_name} attribute"
            tests.tm.reject(msg)

    # --------------------------------------------------------------- roundtrip

    def test_roundtrip_preserves_entry_count(
        self,
        api: p.Ldif.LdifClient,
        oid_integration_fixture: str,
    ) -> None:
        """Parse -> write -> parse keeps the entry count identical."""
        original = self._entries(api, oid_integration_fixture)
        tests.tm.ok(bool(original), msg="no entries in original parse")

        roundtrip = self._roundtrip(api, original)

        tests.tm.that(len(roundtrip), eq=len(original))

    def test_roundtrip_preserves_dns_exactly(
        self,
        api: p.Ldif.LdifClient,
        oid_integration_fixture: str,
    ) -> None:
        """Every DN is preserved byte-for-byte across a round-trip."""
        original = self._entries(api, oid_integration_fixture)
        original_dns = sorted(entry.dn_str for entry in original)

        roundtrip_dns = sorted(entry.dn_str for entry in self._roundtrip(api, original))

        tests.tm.that(roundtrip_dns, eq=original_dns)

    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "acl_attribute",
        ["orclaci", "orclentrylevelaci"],
        ids=["acl", "entry-level-acl"],
    )
    def test_roundtrip_preserves_oracle_acl_value_counts(
        self,
        api: p.Ldif.LdifClient,
        oid_integration_fixture: str,
        acl_attribute: str,
    ) -> None:
        """Total Oracle ACL value counts are invariant across a round-trip."""
        original = self._entries(api, oid_integration_fixture)
        original_count = sum(
            self._attribute_value_count(entry, acl_attribute) for entry in original
        )
        if original_count <= 0:
            msg = f"fixture must contain {acl_attribute} values to be meaningful"
            tests.tm.reject(msg)

        roundtrip_count = sum(
            self._attribute_value_count(entry, acl_attribute)
            for entry in self._roundtrip(api, original)
        )

        tests.tm.that(roundtrip_count, eq=original_count)
