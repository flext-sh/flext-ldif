"""A nearer grant on part of the denied attributes, through the oid→oud pipeline.

An OID entry-level grant of write on one attribute decides that attribute
before the farther ACP's ``by * (nowrite)``. The OUD denial splits by
attribute: the granted attribute excludes the grant's subject, every other
attribute keeps the denial whole (R5, R6b).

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


class TestsFlextLdifOidOudAclNearerPartial:
    """A partial nearer grant splits the farther denial by attribute."""

    INPUT: ClassVar[str] = (
        "dn: dc=example\nobjectClass: top\nobjectClass: domain\ndc: example\n\n"
        "dn: cn=membro,dc=example\nobjectClass: top\nobjectClass: person\n"
        "cn: membro\nsn: membro\n\n"
        "dn: cn=g,dc=example\nobjectClass: top\nobjectClass: groupOfUniqueNames\n"
        "objectClass: orclPrivilegeGroup\ncn: g\nuniqueMember: cn=x,dc=example\n\n"
        "dn: cn=p,dc=example\nobjectClass: top\nobjectClass: orclContainer\ncn: p\n"
        'orclaci: access to attr=(*) by group="cn=g,dc=example" '
        "(read,search,write,compare) by * (read,search,nowrite,compare)\n\n"
        "dn: cn=e,cn=p,dc=example\nobjectClass: top\nobjectClass: orclContainer\n"
        "cn: e\ndescription: d\n"
        'orclentrylevelaci: access to attr=(description) by dn="cn=membro,dc=example" '
        "(read,search,write,compare)\n"
    )

    @classmethod
    def test_partial_grant_splits_the_farther_denial_by_attribute(
        cls, tmp_path: Path
    ) -> None:
        """The member is excluded only on the attribute the nearer level grants."""
        acis = u.Tests.acis_by_dn(
            tm.ok(u.Tests.migrate_oid_to_oud(tmp_path, cls.INPUT)),
            "write",
        )
        tm.that(
            acis["cn=p,dc=example"],
            has=(
                '(targetattr="description")(version 3.0; acl "orclaci 1.2 R5"; '
                'deny (write) (userdn="ldap:///anyone" and not '
                '(groupdn="ldap:///cn=g,dc=example" or '
                'userdn="ldap:///cn=membro,dc=example"));)'
            ),
        )
        tm.that(
            acis["cn=p,dc=example"],
            has=(
                '(targetattr!="description")(version 3.0; acl "orclaci 1.2 R5"; '
                'deny (write) (userdn="ldap:///anyone" and not '
                'groupdn="ldap:///cn=g,dc=example");)'
            ),
        )
        tm.that(
            acis["cn=e,cn=p,dc=example"],
            eq=[
                (
                    '(targetattr="description")(targetscope="base")(version 3.0; '
                    'acl "orclentrylevelaci 1.1 R2"; allow (search,write) '
                    'userdn="ldap:///cn=membro,dc=example";)'
                )
            ],
        )
