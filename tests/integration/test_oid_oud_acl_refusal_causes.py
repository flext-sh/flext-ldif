"""Every OID ACL value the OUD conversion emits no statement for carries a cause.

The consumer accounts for each source ``orclaci``/``orclentrylevelaci`` value
by its origin: an emitted statement carries ``(origin_dn, origin_level,
origin_index)``, and a value that yields no statement of its own carries an
event at the same origin. R6b merges ACIs of one level with an identical
object into the lowest position, so the merged value is accounted for by an
R6b event naming the position whose statements carry it.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from tests import FlextLdifServer, c, tm, u

if TYPE_CHECKING:
    from tests import p


class TestsFlextLdifOidOudAclRefusalCauses:
    """Source ACL values without a statement are accounted for by events."""

    @staticmethod
    def _convert(
        server: p.Ldif.ServerRegistry,
        directory: list[p.Ldif.Entry],
    ) -> p.Ldif.AclDirectoryConversion:
        return tm.ok(
            FlextLdifServer(registry=server.registry)
            .acl(c.Tests.OID)
            .flat_map(
                lambda acl: acl.convert_directory_acls(
                    directory,
                    target_server_type=c.Tests.OUD,
                    suffix="dc=example",
                ),
            ),
        )

    @staticmethod
    def _unaccounted(
        conversion: p.Ldif.AclDirectoryConversion,
        dn: str,
        level: str,
        count: int,
    ) -> list[int]:
        origins = {
            (item.origin_level, item.origin_index)
            for item in conversion.statements
            if item.origin_dn == dn
        } | {
            (event.origin_level, event.origin_index)
            for event in conversion.events
            if event.dn == dn
        }
        return [index for index in range(1, count + 1) if (level, index) not in origins]

    def test_absent_group_value_carries_its_origin_and_cause(
        self,
        server: p.Ldif.ServerRegistry,
    ) -> None:
        """The value naming an absent group has events at its own position."""
        dn = "cn=mix,dc=example"
        entry = u.Tests.create_real_entry(
            dn=dn,
            attributes={
                "objectClass": ["top"],
                "orclaci": [
                    'access to entry by group="cn=admins,dc=example" (browse,add)',
                    'access to entry by group="cn=absent,dc=example" (browse)',
                ],
            },
        )
        conversion = self._convert(
            server,
            [entry, u.Tests.oid_security_group_entry("cn=admins,dc=example")],
        )

        tm.that(self._unaccounted(conversion, dn, "orclaci", 2), eq=[])
        second = {
            event.rule
            for event in conversion.events
            if event.dn == dn
            and (event.origin_level, event.origin_index) == ("orclaci", 2)
        }
        tm.that(second, eq={"R8", "R6b"})

    def test_merged_entry_level_value_names_the_position_it_joined(
        self,
        server: p.Ldif.ServerRegistry,
    ) -> None:
        """An ``orclentrylevelaci`` value merged by R6b has an R6b event."""
        dn = "cn=oraclecontext,dc=example"
        entry = u.Tests.create_real_entry(
            dn=dn,
            attributes={
                "objectClass": ["top"],
                "orclentrylevelaci": [
                    'access to entry by group="cn=admins,dc=example" (browse)',
                    'access to attr=(*) by group="cn=admins,dc=example" (read)',
                    'access to entry by group="cn=admins,dc=example" (add)',
                ],
            },
        )
        conversion = self._convert(
            server,
            [entry, u.Tests.oid_security_group_entry("cn=admins,dc=example")],
        )

        tm.that(self._unaccounted(conversion, dn, "orclentrylevelaci", 3), eq=[])
        merged = [
            event
            for event in conversion.events
            if event.dn == dn and event.rule == "R6b"
        ]
        tm.that([event.origin_index for event in merged], eq=[3])
        tm.that(merged[0].origin_level, eq="orclentrylevelaci")
        tm.that(merged[0].detail, has="position 1")
