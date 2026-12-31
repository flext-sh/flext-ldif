"""A filtered nearer grant under a denial whose farther ACP grants the right.

The denial splits at the grant's node by ``targetfilter``: outside the filter
everyone is denied, inside it everyone but the granted group. The form is the
one measured on OUD for the farther filtered grant, applied at the nearer
node; the nearer case is derived from the measured level precedence (V3-V5)
and is not yet measured itself. The ``cn=Extended Properties`` ACP of the
Oracle Context dump is this shape (a privilege group grant filtered by
``objectclass=orcladdressbook*`` inside the ``cn=OracleContext`` write denial,
under a farther root-DSE grant to ``self``); the conversion refused it before
the split. A filtered entry-level grant has no measured split, so it still
fails closed.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from tests import tm, u

if TYPE_CHECKING:
    from typing import ClassVar


if TYPE_CHECKING:
    from pathlib import Path


class TestsFlextLdifOidOudAclNearerFiltered:
    """The denial splits by the nearer filter instead of failing."""

    INPUT: ClassVar[str] = (
        "dn: dc=example\nobjectClass: top\nobjectClass: domain\ndc: example\n"
        "orclaci: access to attr=(userpassword) by self "
        "(search,read,write,compare) by * (none)\n\n"
        "dn: cn=g,dc=example\nobjectClass: top\nobjectClass: groupOfUniqueNames\n"
        "objectClass: orclPrivilegeGroup\ncn: g\nuniqueMember: cn=x,dc=example\n\n"
        "dn: cn=oc,dc=example\nobjectClass: top\nobjectClass: orclContainer\ncn: oc\n"
        "orclaci: access to attr=(*) by * "
        "(read,search,nowrite,noselfwrite,compare)\n\n"
        "dn: cn=ep,cn=oc,dc=example\nobjectClass: top\nobjectClass: orclContainer\n"
        "cn: ep\n"
        "orclaci: access to attr=(*) filter=(objectclass=orcladdressbook*) "
        'by group="cn=g,dc=example" (read,search,compare,write) '
        "by * (read,search,nowrite,noselfwrite,compare)\n"
    )
    ENTRY_INPUT: ClassVar[str] = (
        "dn: dc=example\nobjectClass: top\nobjectClass: domain\ndc: example\n"
        'orclaci: access to attr=(*) by dn="cn=membro,dc=example" '
        "(read,search,compare,write) by * "
        "(read,search,nowrite,noselfwrite,compare)\n\n"
        "dn: cn=membro,dc=example\nobjectClass: top\nobjectClass: person\n"
        "cn: membro\nsn: membro\n\n"
        "dn: cn=oc,dc=example\nobjectClass: top\nobjectClass: orclContainer\ncn: oc\n"
        "orclaci: access to attr=(*) by * "
        "(read,search,nowrite,noselfwrite,compare)\n\n"
        "dn: cn=ep,cn=oc,dc=example\nobjectClass: top\nobjectClass: orclContainer\n"
        "cn: ep\n"
        "orclentrylevelaci: access to attr=(*) "
        'filter=(objectclass=orcladdressbook*) by dn="cn=membro,dc=example" '
        "(read,search,compare,write)\n"
    )

    @classmethod
    def _migrate(
        cls, tmp_path: Path, content: str
    ) -> tuple[bool, str, dict[str, list[str]]]:
        """Migrate one fixture and return its outcome and ACIs by DN.

        Returns:
            Success, the failure text, and the ``aci`` values per output DN.

        """
        result = u.Tests.migrate_oid_to_oud(tmp_path, content)
        if result.failure:
            return False, result.error or "", {}
        return True, "", dict(u.Tests.acis_by_dn(result.value))

    def test_nearer_filter_splits_the_denial(self, tmp_path: Path) -> None:
        """The EP denial is whole outside the filter and group-aware inside it."""
        ok, error, acis_by_dn = self._migrate(tmp_path, self.INPUT)
        tm.that(error, eq="")
        tm.that(ok, eq=True)
        tm.that(
            acis_by_dn["cn=ep,cn=oc,dc=example"],
            eq=[
                (
                    '(targetattr="*")(targetfilter="(!(objectclass=orcladdressbook*))")'
                    '(version 3.0; acl "orclaci 1.1 R5"; deny (write) '
                    'userdn="ldap:///anyone";)'
                ),
                (
                    '(targetattr="*")(targetfilter="(objectclass=orcladdressbook*)")'
                    '(version 3.0; acl "orclaci 1.1 R5"; deny (write) '
                    '(userdn="ldap:///anyone" and not groupdn="ldap:///cn=g,dc=example");)'
                ),
                (
                    '(targetattr="*")(targetfilter="(objectclass=orcladdressbook*)")'
                    '(version 3.0; acl "orclaci 1.1 R1"; allow (search,write) '
                    'groupdn="ldap:///cn=g,dc=example";)'
                ),
                (
                    '(targetattr="*")(targetfilter="(objectclass=orcladdressbook*)")'
                    '(version 3.0; acl "orclaci 1.2 R1"; allow (search) '
                    'userdn="ldap:///all";)'
                ),
                (
                    '(targetattr="*")(targetfilter="(objectclass=orcladdressbook*)")'
                    '(version 3.0; acl "orclaci 1.2 R5"; deny (write,selfwrite) '
                    '(userdn="ldap:///anyone" and not '
                    'groupdn="ldap:///cn=g,dc=example");)'
                ),
            ],
        )

    def test_anchor_excludes_the_grant_node(self, tmp_path: Path) -> None:
        """The denial that encloses the grant node excludes it by target."""
        ok, _, acis_by_dn = self._migrate(tmp_path, self.INPUT)
        tm.that(ok, eq=True)
        tm.that(
            acis_by_dn["cn=oc,dc=example"],
            has=(
                '(target!="ldap:///cn=ep,cn=oc,dc=example")(targetattr="*")'
                '(version 3.0; acl "orclaci 1.1 R5"; deny (write) '
                'userdn="ldap:///anyone";)'
            ),
        )

    def test_filtered_entry_level_grant_still_fails_closed(
        self, tmp_path: Path
    ) -> None:
        """An entry-level filtered grant has no measured split and is refused."""
        ok, error, acis_by_dn = self._migrate(tmp_path, self.ENTRY_INPUT)
        tm.that(ok, eq=False)
        tm.that(acis_by_dn, eq={})
        tm.that(error, has="filtered entry-level grant of write")
