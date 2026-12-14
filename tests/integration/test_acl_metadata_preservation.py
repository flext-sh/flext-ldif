"""ACL Metadata Preservation Tests for OID and OUD.

Behavioral contract: parsing server-specific ACLs preserves each ACL feature in
the entry's public metadata extensions, and the extensions survive a
parse -> write -> parse round-trip. Every assertion targets observable public
behavior: the `r[T]` outcome of `parse_ldif` / `write`, the parsed entry count,
and the public `entry.metadata.extensions` mapping state.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import flext_infra

import tests
from tests import c, p

if TYPE_CHECKING:
    from tests import t


class TestsFlextLdifAclMetadataPreservation:
    """Behavioral tests for OID/OUD ACL metadata preservation and round-trips."""

    @flext_infra.FlextInfraTestRunner.nodes.fixture
    @staticmethod
    def api() -> p.Ldif.LdifClient:
        """Provide a real LDIF client (public facade, no mocked internals).

        Returns:
            The resulting ``p.Ldif.LdifClient``.

        """
        return tests.ldif()

    @staticmethod
    def _extensions(entry: p.Ldif.Entry) -> t.JsonMapping:
        """Read validated public metadata extensions without copying them.

        Returns:
            The resulting ``t.JsonMapping``.

        """
        metadata = tests.tm.not_none(entry.metadata)
        return metadata.extensions

    @staticmethod
    def _parse_single(
        api: p.Ldif.LdifClient,
        ldif_text: str,
        server_type: str,
    ) -> p.Ldif.Entry:
        """Parse LDIF that must yield exactly one entry; assert the r[T] success.

        Returns:
            The resulting ``m.Ldif.Entry``.

        """
        result = api.parse_ldif(ldif_text, server_type=server_type)
        tests.tm.ok(result)
        response: p.Ldif.ParseResponse = result.unwrap()
        entries = response.entries
        tests.tm.that(len(entries), eq=1)
        entry: p.Ldif.Entry = entries[0]
        return entry

    # -- OID ACL feature preservation ------------------------------------

    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("acl_clause", "extension_key", "expected"),
        [
            flext_infra.FlextInfraTestRunner.nodes.param(
                "access to entry by * (browse) bindmode=(Simple)",
                c.Ldif.ACL_BINDMODE,
                "Simple",
                id="bindmode",
            ),
            flext_infra.FlextInfraTestRunner.nodes.param(
                "access to entry by * (browse) DenyGroupOverride",
                c.Ldif.ACL_DENY_GROUP_OVERRIDE,
                True,
                id="deny-group-override",
            ),
            flext_infra.FlextInfraTestRunner.nodes.param(
                "access to entry by * (browse) AppendToAll",
                c.Ldif.ACL_APPEND_TO_ALL,
                True,
                id="append-to-all",
            ),
            flext_infra.FlextInfraTestRunner.nodes.param(
                "access to entry by * (browse) "
                "bindipfilter=(orclipaddress=192.168.1.*)",
                c.Ldif.ACL_BIND_IP_FILTER,
                "orclipaddress=192.168.1.*",
                id="bind-ip-filter",
            ),
            flext_infra.FlextInfraTestRunner.nodes.param(
                "access to entry by * (add) "
                "constraintonaddedobject=(objectclass=person)",
                c.Ldif.ACL_CONSTRAIN_TO_ADDED_OBJECT,
                "objectclass=person",
                id="constrain-to-added-object",
            ),
        ],
    )
    def test_oid_feature_preserved_in_extensions(
        self,
        api: p.Ldif.LdifClient,
        acl_clause: str,
        extension_key: str,
        *,
        expected: str | bool,
    ) -> None:
        """Each OID ACL feature surfaces under its extension key after parsing."""
        ldif_text = (
            "dn: cn=test,dc=example,dc=com\n"
            f"orclaci: {acl_clause}\n"
            "objectClass: person\n"
            "cn: test\n"
        )
        entry = self._parse_single(api, ldif_text, c.Tests.OID)
        tests.tm.that(self._extensions(entry).get(extension_key), eq=expected)

    def test_oid_all_features_preserved_together(self, api: p.Ldif.LdifClient) -> None:
        """A single OID ACL carrying every feature preserves them all at once."""
        ldif_text = (
            "dn: cn=test,dc=example,dc=com\n"
            "orclaci: access to entry by * (browse) bindmode=(Simple) "
            "DenyGroupOverride AppendToAll "
            "bindipfilter=(orclipaddress=192.168.1.*) "
            "constraintonaddedobject=(objectclass=person)\n"
            "objectClass: person\n"
            "cn: test\n"
        )
        extensions = self._extensions(self._parse_single(api, ldif_text, c.Tests.OID))
        tests.tm.that(extensions.get(c.Ldif.ACL_BINDMODE), eq="Simple")
        tests.tm.that(extensions.get(c.Ldif.ACL_DENY_GROUP_OVERRIDE), eq=True, is_=bool)
        tests.tm.that(extensions.get(c.Ldif.ACL_APPEND_TO_ALL), eq=True, is_=bool)
        tests.tm.that(
            extensions.get(c.Ldif.ACL_BIND_IP_FILTER),
            eq="orclipaddress=192.168.1.*",
        )
        tests.tm.that(
            extensions.get(c.Ldif.ACL_CONSTRAIN_TO_ADDED_OBJECT),
            eq="objectclass=person",
        )

    # -- OUD ACI feature preservation ------------------------------------

    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("aci", "extension_key", "expected"),
        [
            flext_infra.FlextInfraTestRunner.nodes.param(
                '(targetattr="cn")(targattrfilters="add=cn:(cn=admin)")'
                '(version 3.0; acl "test"; allow (read) userdn="ldap:///self";)',
                c.Ldif.ACL_TARGETATTR_FILTERS,
                "add=cn:(cn=admin)",
                id="targattrfilters",
            ),
            flext_infra.FlextInfraTestRunner.nodes.param(
                '(targetattr="*")(targetcontrol="1.3.6.1.4.1.42.2.27.9.5.2")'
                '(version 3.0; acl "test"; allow (read) userdn="ldap:///self";)',
                c.Ldif.ACL_TARGET_CONTROL,
                "1.3.6.1.4.1.42.2.27.9.5.2",
                id="targetcontrol",
            ),
            flext_infra.FlextInfraTestRunner.nodes.param(
                '(targetattr="*")(extop="1.3.6.1.4.1.26027.1.6.1")'
                '(version 3.0; acl "test"; allow (read) userdn="ldap:///self";)',
                c.Ldif.ACL_EXTOP,
                "1.3.6.1.4.1.26027.1.6.1",
                id="extop",
            ),
            flext_infra.FlextInfraTestRunner.nodes.param(
                '(targetattr="*")(version 3.0; acl "test"; allow (read) '
                'userdn="ldap:///self" and ip="192.168.1.0/24";)',
                c.Ldif.ACL_BIND_IP_FILTER,
                "192.168.1.0/24",
                id="bind-ip",
            ),
            flext_infra.FlextInfraTestRunner.nodes.param(
                '(targetattr="*")(version 3.0; acl "test"; allow (read) '
                'userdn="ldap:///self" and dns="*.example.com";)',
                c.Ldif.ACL_BIND_DNS,
                "*.example.com",
                id="bind-dns",
            ),
            flext_infra.FlextInfraTestRunner.nodes.param(
                '(targetattr="*")(version 3.0; acl "test"; allow (read) '
                'userdn="ldap:///self" and dayofweek="Mon,Tue,Wed";)',
                c.Ldif.ACL_BIND_DAYOFWEEK,
                "Mon,Tue,Wed",
                id="bind-dayofweek",
            ),
            flext_infra.FlextInfraTestRunner.nodes.param(
                '(targetattr="*")(version 3.0; acl "test"; allow (read) '
                'userdn="ldap:///self" and timeofday >= "0800";)',
                c.Ldif.ACL_BIND_TIMEOFDAY,
                ">=0800",
                id="bind-timeofday",
            ),
            flext_infra.FlextInfraTestRunner.nodes.param(
                '(targetattr="*")(version 3.0; acl "test"; allow (read) '
                'userdn="ldap:///self" and authmethod = "ssl";)',
                c.Ldif.ACL_AUTHMETHOD,
                "ssl",
                id="bind-authmethod",
            ),
            flext_infra.FlextInfraTestRunner.nodes.param(
                '(targetattr="*")(version 3.0; acl "test"; allow (read) '
                'userdn="ldap:///self" and ssf >= "128";)',
                c.Ldif.ACL_SSF,
                ">=128",
                id="bind-ssf",
            ),
        ],
    )
    def test_oud_feature_preserved_in_extensions(
        self,
        api: p.Ldif.LdifClient,
        aci: str,
        extension_key: str,
        expected: str,
    ) -> None:
        """Each OUD ACI feature surfaces under its extension key after parsing."""
        ldif_text = (
            "dn: cn=test,dc=example,dc=com\n"
            f"aci: {aci}\n"
            "objectClass: person\n"
            "cn: test\n"
        )
        entry = self._parse_single(api, ldif_text, c.Tests.OUD)
        tests.tm.that(self._extensions(entry).get(extension_key), eq=expected)

    def test_oud_all_features_preserved_together(self, api: p.Ldif.LdifClient) -> None:
        """A single OUD ACI carrying every feature preserves them all at once."""
        ldif_text = (
            "dn: cn=test,dc=example,dc=com\n"
            'aci: (targetattr="cn")(targattrfilters="add=cn:(cn=admin)")'
            '(targetcontrol="1.3.6.1.4.1.42.2.27.9.5.2")'
            '(extop="1.3.6.1.4.1.26027.1.6.1")'
            '(version 3.0; acl "test"; allow (read) userdn="ldap:///self" '
            'and ip="192.168.1.0/24" and dns="*.example.com" '
            'and dayofweek="Mon,Tue,Wed" and timeofday >= "0800" '
            'and authmethod = "ssl" and ssf >= "128";)\n'
            "objectClass: person\n"
            "cn: test\n"
        )
        extensions = self._extensions(self._parse_single(api, ldif_text, c.Tests.OUD))
        tests.tm.that(
            extensions.get(c.Ldif.ACL_TARGETATTR_FILTERS), eq="add=cn:(cn=admin)"
        )
        tests.tm.that(
            extensions.get(c.Ldif.ACL_TARGET_CONTROL),
            eq="1.3.6.1.4.1.42.2.27.9.5.2",
        )
        tests.tm.that(extensions.get(c.Ldif.ACL_EXTOP), eq="1.3.6.1.4.1.26027.1.6.1")
        tests.tm.that(extensions.get(c.Ldif.ACL_BIND_IP_FILTER), eq="192.168.1.0/24")
        tests.tm.that(extensions.get(c.Ldif.ACL_BIND_DNS), eq="*.example.com")
        tests.tm.that(extensions.get(c.Ldif.ACL_BIND_DAYOFWEEK), eq="Mon,Tue,Wed")
        tests.tm.not_none(extensions.get(c.Ldif.ACL_BIND_TIMEOFDAY))
        tests.tm.that(extensions.get(c.Ldif.ACL_AUTHMETHOD), eq="ssl")
        tests.tm.not_none(extensions.get(c.Ldif.ACL_SSF))

    # -- Round-trip preservation (parse -> write -> parse) ----------------

    def test_oid_acl_survives_round_trip(self, api: p.Ldif.LdifClient) -> None:
        """OID ACL metadata is identical after a write/re-parse round-trip."""
        original = (
            "dn: cn=test,dc=example,dc=com\n"
            "orclaci: access to entry by * (browse) bindmode=(Simple) "
            "DenyGroupOverride\n"
            "objectClass: person\n"
            "cn: test\n"
        )
        entry = self._parse_single(api, original, c.Tests.OID)

        write_result = api.write([entry], server_type=c.Tests.OID)
        tests.tm.ok(write_result)
        written = tests.tm.not_none(write_result.unwrap().content)

        reparsed = self._parse_single(api, written, c.Tests.OID)
        extensions = self._extensions(reparsed)
        tests.tm.that(extensions.get(c.Ldif.ACL_BINDMODE), eq="Simple")
        tests.tm.that(extensions.get(c.Ldif.ACL_DENY_GROUP_OVERRIDE), eq=True, is_=bool)

    def test_oud_aci_survives_round_trip(self, api: p.Ldif.LdifClient) -> None:
        """OUD ACI metadata is identical after a write/re-parse round-trip."""
        original = (
            "dn: cn=test,dc=example,dc=com\n"
            'aci: (targetattr="*")(targattrfilters="add=cn:(cn=admin)")'
            '(version 3.0; acl "test"; allow (read) userdn="ldap:///self" '
            'and ip="192.168.1.0/24";)\n'
            "objectClass: person\n"
            "cn: test\n"
        )
        entry = self._parse_single(api, original, c.Tests.OUD)

        write_result = api.write([entry], server_type=c.Tests.OUD)
        tests.tm.ok(write_result)
        written = tests.tm.not_none(write_result.unwrap().content)

        reparsed = self._parse_single(api, written, c.Tests.OUD)
        extensions = self._extensions(reparsed)
        tests.tm.that(
            extensions.get(c.Ldif.ACL_TARGETATTR_FILTERS), eq="add=cn:(cn=admin)"
        )
        tests.tm.that(extensions.get(c.Ldif.ACL_BIND_IP_FILTER), eq="192.168.1.0/24")
