"""Behavioral integration tests for LDIF categorization with real-world data.

These tests exercise ONLY the public categorization contract exposed by the
``flext_ldif.ldif`` facade:

- ``categorization(...)`` service factory,
- ``validate_dns`` / ``categorize_entries`` / ``filter_by_base_dn`` (``r[T]`` and
  ``FlexibleCategories`` public surface),
- ``parse_ldif`` end-to-end pipeline,
- the ``u.Ldif.under_base`` public utility contract.

The core business rule under test: entries are placed and filtered using a
hierarchical DN check (``under_base``), never substring matching, so
``dc=example2`` is never treated as being under ``dc=example``.

Generic ``dc=example`` data is used deliberately; project-specific scenarios
live in the consuming migration projects.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import MutableSequence
from typing import TYPE_CHECKING

import flext_infra

import tests
from tests import c, p, u

if TYPE_CHECKING:
    from collections.abc import Sequence


_BASE_DN = "dc=example"


class TestsFlextLdifCategorizationRealData:
    """Behavioral tests for categorization with real-world DN scenarios."""

    @staticmethod
    def _entry(dn: str, objectclass: str) -> p.Ldif.Entry:
        """Build an in-memory entry with a single objectClass.

        Returns:
            The resulting ``m.Ldif.Entry``.

        """
        return tests.m.Ldif.Entry(
            dn=tests.m.Ldif.DN(value=dn),
            attributes=tests.m.Ldif.Attributes(
                attributes={"objectClass": [objectclass]},
                attribute_metadata={},
            ),
        )

    @staticmethod
    def _acl_entry(dn: str) -> p.Ldif.Entry:
        """Build an in-memory entry carrying an ACI attribute.

        Returns:
            The resulting ``m.Ldif.Entry``.

        """
        return tests.m.Ldif.Entry(
            dn=tests.m.Ldif.DN(value=dn),
            attributes=tests.m.Ldif.Attributes(
                attributes={"aci": ['(targetattr="*")(version 3.0;acl "test";)']},
                attribute_metadata={},
            ),
        )

    @flext_infra.FlextInfraTestRunner.nodes.fixture
    def hierarchy_entries(self) -> MutableSequence[p.Ldif.Entry]:
        """Mixed entries: three under dc=example, two under dc=example2.

        Returns:
            The resulting ``MutableSequence[p.Ldif.Entry]``.

        """
        return [
            self._entry("dc=example", "domain"),
            self._entry("ou=users,dc=example", "organizationalUnit"),
            self._entry("cn=user1,ou=users,dc=example", "person"),
            self._entry("dc=example2", "domain"),
            self._entry("ou=test,dc=example2", "organizationalUnit"),
        ]

    @staticmethod
    def _dns(entries: Sequence[p.Ldif.Entry]) -> set[str]:
        """Collect the DN string values from a category bucket.

        Returns:
            The resulting ``set[str]``.

        """
        return {e.dn.value for e in entries if e.dn is not None}

    def _categorize_filter_and_split(
        self,
        categorization: p.Ldif.CategorizationService,
        entries: Sequence[p.Ldif.Entry],
    ) -> tuple[set[str], set[str], set[str]]:
        """Validate, categorize, base-DN filter, then split category DN sets.

        Returns:
            The resulting ``tuple[set[str], set[str], set[str]]``.

        """
        validated = categorization.validate_dns(list(entries))
        tests.tm.ok(validated)
        categorized = categorization.categorize_entries(validated.value)
        tests.tm.ok(categorized)
        filtered = categorization.filter_by_base_dn(categorized.value)
        return (
            self._dns(filtered.get(c.Ldif.Categories.HIERARCHY)),
            self._dns(filtered.get(c.Ldif.Categories.USERS)),
            self._dns(filtered.get(c.Ldif.Categories.REJECTED)),
        )

    # -- validate_dns ---------------------------------------------------------

    def test_validate_dns_succeeds_and_returns_all_valid_entries(
        self,
        hierarchy_entries: MutableSequence[p.Ldif.Entry],
    ) -> None:
        """validate_dns returns a success result preserving every valid entry."""
        categorization = tests.ldif.categorization(
            base_dn=_BASE_DN, server_type=c.Tests.OUD
        )

        result = categorization.validate_dns(hierarchy_entries)

        tests.tm.ok(result)
        tests.tm.that(len(result.value), eq=len(hierarchy_entries))
        tests.tm.that(self._dns(result.value), eq=self._dns(hierarchy_entries))

    # -- categorize_entries ---------------------------------------------------

    def test_categorize_entries_places_domains_ous_and_people_by_contract(
        self,
        hierarchy_entries: MutableSequence[p.Ldif.Entry],
    ) -> None:
        """Domains/OUs categorize as HIERARCHY, person entries as USERS."""
        categorization = tests.ldif.categorization(
            base_dn=_BASE_DN, server_type=c.Tests.OUD
        )
        validated = categorization.validate_dns(hierarchy_entries)
        tests.tm.ok(validated)

        result = categorization.categorize_entries(validated.value)

        tests.tm.ok(result)
        categories = result.value
        hierarchy = self._dns(categories.get(c.Ldif.Categories.HIERARCHY))
        users = self._dns(categories.get(c.Ldif.Categories.USERS))
        tests.tm.that(hierarchy, has="dc=example")
        tests.tm.that(hierarchy, has="ou=users,dc=example")
        tests.tm.that(users, has="cn=user1,ou=users,dc=example")

    def test_categorize_entry_with_no_matching_rule_is_rejected(self) -> None:
        """An entry whose objectClass matches no category lands in REJECTED."""
        categorization = tests.ldif.categorization(
            base_dn=_BASE_DN, server_type=c.Tests.OUD
        )
        unknown = [self._entry("cn=mystery,dc=example", "unmodeledClass")]
        validated = categorization.validate_dns(unknown)
        tests.tm.ok(validated)

        result = categorization.categorize_entries(validated.value)

        tests.tm.ok(result)
        rejected = self._dns(result.value.get(c.Ldif.Categories.REJECTED))
        tests.tm.that(rejected, has="cn=mystery,dc=example")

    # -- filter_by_base_dn (substring safety) --------------------------------

    def test_filter_by_base_dn_keeps_under_base_and_rejects_outside(
        self,
        hierarchy_entries: MutableSequence[p.Ldif.Entry],
    ) -> None:
        """Base-DN filtering uses hierarchy, so dc=example2 never matches dc=example."""
        categorization = tests.ldif.categorization(
            base_dn=_BASE_DN, server_type=c.Tests.OUD
        )
        hierarchy, users, rejected = self._categorize_filter_and_split(
            categorization,
            hierarchy_entries,
        )
        tests.tm.that(hierarchy, has="dc=example")
        tests.tm.that(hierarchy, has="ou=users,dc=example")
        tests.tm.that(users, has="cn=user1,ou=users,dc=example")
        # Substring false-positive prevention: dc=example2 subtree is rejected.
        tests.tm.that(rejected, has="dc=example2")
        tests.tm.that(rejected, has="ou=test,dc=example2")
        tests.tm.that(hierarchy, lacks="dc=example2")
        tests.tm.that(hierarchy, lacks="ou=test,dc=example2")

    def test_filter_by_base_dn_partitions_acls_by_hierarchy(self) -> None:
        """ACLs under the base DN are kept in ACL; those outside are rejected."""
        acl_entries = [
            self._acl_entry("dc=example"),
            self._acl_entry("ou=users,dc=example"),
            self._acl_entry("dc=example2"),
            self._acl_entry("cn=settings"),
        ]
        categorization = tests.ldif.categorization(
            base_dn=_BASE_DN, server_type=c.Tests.OUD
        )
        validated = categorization.validate_dns(acl_entries)
        tests.tm.ok(validated)
        categorized = categorization.categorize_entries(validated.value)
        tests.tm.ok(categorized)

        filtered = categorization.filter_by_base_dn(categorized.value)

        acls = self._dns(filtered.get(c.Ldif.Categories.ACL))
        rejected = self._dns(filtered.get(c.Ldif.Categories.REJECTED))
        tests.tm.that(acls, has="dc=example")
        tests.tm.that(acls, has="ou=users,dc=example")
        tests.tm.that(acls, lacks="dc=example2")
        tests.tm.that(rejected, has="dc=example2")
        tests.tm.that(rejected, has="cn=settings")

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("dn", "base_dn", "expected"),
        [
            ("dc=example", "dc=example", True),
            ("ou=users,dc=example", "dc=example", True),
            ("cn=user1,ou=users,dc=example", "dc=example", True),
            ("DC=Example", "dc=example", True),
            ("dc=example2", "dc=example", False),
            ("ou=test,dc=example2", "dc=example", False),
            ("cn=settings", "dc=example", False),
            ("dc=example", None, False),
            (None, "dc=example", False),
        ],
    )
    def test_is_under_base_uses_hierarchy_not_substring(
        dn: str | None,
        base_dn: str | None,
        *,
        expected: bool,
    ) -> None:
        """The public under_base contract rejects substring false positives."""
        tests.tm.that(u.Ldif.under_base(dn, base_dn) is expected, truth=True)

    # -- end-to-end pipeline --------------------------------------------------

    def test_parse_categorize_filter_pipeline_from_ldif_text(self) -> None:
        """Full pipeline: parse LDIF text, categorize, then filter by base DN."""
        ldif_content = (
            "dn: dc=example\nobjectClass: domain\ndc: example\n\n"
            "dn: ou=users,dc=example\nobjectClass: organizationalUnit\nou: users\n\n"
            "dn: cn=admin,ou=users,dc=example\n"
            "objectClass: person\ncn: admin\nsn: Admin\n\n"
            "dn: cn=user1,ou=users,dc=example\n"
            "objectClass: person\ncn: user1\nsn: User1\n\n"
            "dn: dc=example2\nobjectClass: domain\ndc: example2\n\n"
            "dn: ou=test,dc=example2\nobjectClass: organizationalUnit\nou: test\n"
        )
        api = tests.ldif()

        parsed = api.parse_ldif(value=ldif_content, server_type=c.Tests.RFC)

        tests.tm.ok(parsed)
        entries = parsed.value.entries
        tests.tm.that(len(entries), eq=6)

        categorization = api.categorization(base_dn=_BASE_DN, server_type=c.Tests.OUD)
        hierarchy, users, rejected = self._categorize_filter_and_split(
            categorization,
            entries,
        )
        tests.tm.that({"dc=example", "ou=users,dc=example"} <= hierarchy, truth=True)
        tests.tm.that(
            {"cn=admin,ou=users,dc=example", "cn=user1,ou=users,dc=example"} <= users,
            truth=True,
        )
        tests.tm.that({"dc=example2", "ou=test,dc=example2"} <= rejected, truth=True)
