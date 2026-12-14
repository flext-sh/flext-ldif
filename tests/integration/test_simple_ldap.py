"""Behavioral integration tests for the flext-ldif facade against live LDAP.

These tests assert observable public behavior of the ``ldif()`` facade and the
``m.Ldif.Entry`` model contract: capturing a live LDAP entry, serializing it to
LDIF text, and parsing that text back. Only the ldap3 connection is treated as
an external boundary; every flext-ldif assertion goes through the public API.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import flext_infra

import tests
from tests import c

if TYPE_CHECKING:
    from collections.abc import Callable

from tests import p, t

if TYPE_CHECKING:
    from collections.abc import Mapping


pytestmark = flext_infra.FlextInfraTestRunner.nodes.mark.docker


class TestsFlextLdifSimpleLdap:
    """Behavior contract for the flext-ldif facade over live LDAP data."""

    @staticmethod
    def _capture_live_entry(
        ldap_connection: p.Ldif.Ldap3Connection,
        base_dn: str,
        username: str,
    ) -> p.Ldif.Entry:
        """Create a person entry in LDAP and return it as an ``m.Ldif.Entry``.

        The ldap3 connection is the external boundary; the returned value is the
        public flext-ldif model the tests assert against.

        Returns:
            The resulting ``m.Ldif.Entry``.

        """
        test_dn = f"cn={username},{base_dn}"
        ldap_connection.search(
            test_dn,
            "(objectClass=*)",
            search_scope=c.Ldap3SearchScope.BASE.value,
        )
        if ldap_connection.entries:
            ldap_connection.delete(test_dn)
        ldap_connection.add(test_dn, ["person"], {"cn": username, "sn": "Test"})
        ldap_connection.search(
            test_dn,
            "(objectClass=*)",
            search_scope=c.Ldap3SearchScope.BASE.value,
            attributes=["*"],
        )
        ldap_entry = ldap_connection.entries[0]
        entry_dn = tests.tm.not_none(ldap_entry.entry_dn)
        attrs: t.MutableAttributeMapping = {
            attr: [str(value) for value in ldap_entry[attr].values]
            for attr in ldap_entry.entry_attributes
        }
        entry_result = tests.m.Ldif.Entry.create(dn=entry_dn, attributes=attrs)
        tests.tm.ok(entry_result)
        entry: p.Ldif.Entry = entry_result.unwrap()
        return entry

    @staticmethod
    def test_bound_connection_reaches_configured_base_dn(
        ldap_connection: p.Ldif.Ldap3Connection,
        ldap_container: Mapping[str, str],
    ) -> None:
        """A base-scoped search on the configured base DN yields its entry."""
        base_dn = ldap_container.get("base_dn", "dc=flext,dc=local")

        found = ldap_connection.search(
            base_dn,
            "(objectClass=*)",
            search_scope=c.Ldap3SearchScope.BASE.value,
        )

        tests.tm.that(ldap_connection.bound)
        tests.tm.that(found)
        tests.tm.that(len(ldap_connection.entries) >= 1)

    def test_entry_create_exposes_attributes_through_public_api(
        self,
        ldap_connection: p.Ldif.Ldap3Connection,
        ldap_container: Mapping[str, str],
        make_test_username: Callable[[str], str],
    ) -> None:
        """A model built from a live entry exposes dn and attributes publicly."""
        base_dn = ldap_container.get("base_dn", "dc=flext,dc=local")
        username = make_test_username("CreateTest")

        entry = self._capture_live_entry(ldap_connection, base_dn, username)

        try:
            attributes = entry.attributes_dict
            tests.tm.that(entry.dn_str, eq=f"cn={username},{base_dn}")
            tests.tm.that(attributes, has="cn")
            tests.tm.that(attributes, has="sn")
            tests.tm.that(attributes["cn"], has=username)
            tests.tm.that(attributes["sn"], has="Test")
        finally:
            ldap_connection.delete(f"cn={username},{base_dn}")

    def test_write_serializes_entry_to_ldif_content(
        self,
        ldap_connection: p.Ldif.Ldap3Connection,
        ldap_container: Mapping[str, str],
        make_test_username: Callable[[str], str],
    ) -> None:
        """write() returns success with LDIF content and matching statistics."""
        base_dn = ldap_container.get("base_dn", "dc=flext,dc=local")
        username = make_test_username("WriteTest")
        entry = self._capture_live_entry(ldap_connection, base_dn, username)

        try:
            write_result = tests.ldif().write([entry])

            tests.tm.ok(write_result)
            response = write_result.unwrap()
            tests.tm.not_none(response.content)
            tests.tm.that(response.statistics.total_entries, eq=1)
            tests.tm.that(response.statistics.processed_entries, eq=1)
            tests.tm.that(response.content, has=f"cn: {username}")
            tests.tm.that(response.content, has="sn: Test")
        finally:
            ldap_connection.delete(f"cn={username},{base_dn}")

    def test_written_entry_roundtrips_through_parse(
        self,
        ldap_connection: p.Ldif.Ldap3Connection,
        ldap_container: Mapping[str, str],
        make_test_username: Callable[[str], str],
    ) -> None:
        """Parsing the LDIF produced by write() recovers the original entry."""
        base_dn = ldap_container.get("base_dn", "dc=flext,dc=local")
        username = make_test_username("RoundtripTest")
        entry = self._capture_live_entry(ldap_connection, base_dn, username)
        api = tests.ldif()

        try:
            write_result = api.write([entry])
            tests.tm.ok(write_result)
            content = tests.tm.not_none(write_result.unwrap().content)

            parse_result = api.parse_string(content)

            tests.tm.ok(parse_result)
            parsed = parse_result.unwrap().entries
            tests.tm.that(len(parsed), eq=1)
            recovered = parsed[0]
            tests.tm.that(recovered.dn_str, eq=entry.dn_str)
            recovered_values = [
                value
                for values in recovered.attributes_dict.values()
                for value in values
            ]
            tests.tm.that(recovered_values, has=username)
            tests.tm.that(recovered_values, has="Test")
        finally:
            ldap_connection.delete(f"cn={username},{base_dn}")
