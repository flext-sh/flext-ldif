"""Unit tests for LDIF collection-oriented models.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import MutableSequence
from typing import TYPE_CHECKING

from flext_infra import FlextInfraTestRunner

from tests import c, m, p, t, tm, u

if TYPE_CHECKING:
    from collections.abc import Iterable


class TestsFlextLdifModelsCollections:
    """Cover DynamicCounts, SchemaContent, and FlexibleCategories behavior."""

    @staticmethod
    def _entry(cn_value: str) -> p.Ldif.Entry:
        return u.Tests.create_real_entry(
            dn=c.Tests.ENTRIES_DN_VALID,
            attributes={
                c.Tests.NAME_OBJECTCLASS: list(c.Tests.ENTRIES_OBJECTCLASS_PERSON),
                c.Tests.NAME_CN: [cn_value],
                c.Tests.NAME_SN: [c.Tests.ATTR_VALUE_TEST],
            },
        )

    @staticmethod
    def test_dynamic_counts_exposes_count_mapping_contract() -> None:
        """Test dynamic counts exposes count mapping contract."""
        expected = {
            c.Ldif.Category.USERS.value: 3,
            c.Ldif.Category.GROUPS.value: 2,
            c.Ldif.Category.SCHEMA.value: 0,
        }
        counts = m.Ldif.DynamicCounts.model_validate(expected)

        tm.that(len(counts), eq=3)
        tm.that(c.Ldif.Category.USERS.value in counts)
        tm.that(counts[c.Ldif.Category.USERS.value], eq=3)
        tm.that(counts[c.Ldif.Category.GROUPS.value], eq=2)
        tm.that(counts[c.Ldif.Category.SCHEMA.value], eq=0)
        tm.that(counts.get(c.Ldif.Category.ACL.value, 9), eq=9)
        tm.that(counts.items(), eq=expected.items())
        tm.that(counts.model_dump(), eq=expected)

    @staticmethod
    @FlextInfraTestRunner.nodes.mark.parametrize("value", [True, "2", 2.5, None])
    def test_dynamic_counts_rejects_non_integer_values(value: t.JsonValue) -> None:
        """Invalid counts fail at admission rather than becoming zero on reads."""
        with FlextInfraTestRunner.nodes.raises(m.ValidationError):
            m.Ldif.DynamicCounts.model_validate({c.Ldif.Category.USERS.value: value})

    @staticmethod
    def test_dynamic_counts_missing_key_raises_key_error() -> None:
        """Test dynamic counts missing key raises key error."""
        counts = m.Ldif.DynamicCounts()

        with FlextInfraTestRunner.nodes.raises(KeyError, match="missing"):
            _ = counts["missing"]

    @staticmethod
    def test_dynamic_counts_exposes_validated_counts_without_setters() -> None:
        """The constructor owns validated values consumed through mapping views."""
        expected_count = 4
        counts = m.Ldif.DynamicCounts.model_validate({
            c.Ldif.Category.REJECTED.value: expected_count
        })

        tm.that(counts.get(c.Ldif.Category.REJECTED.value), eq=expected_count)
        tm.that(counts[c.Ldif.Category.REJECTED.value], eq=expected_count)
        tm.that(
            counts.items(),
            eq={c.Ldif.Category.REJECTED.value: expected_count}.items(),
        )

        def contains_expected(values: Iterable[int]) -> bool:
            return expected_count in values

        tm.that(counts.values(), where=contains_expected)

    @staticmethod
    def test_schema_content_accepts_empty_sequences() -> None:
        """Test schema content accepts empty sequences."""
        schema_content = m.Ldif.SchemaContent.model_validate({
            "attributes": [],
            "object_classes": [],
        })

        tm.that(schema_content.attributes, eq=[])
        tm.that(schema_content.object_classes, eq=[])

    @staticmethod
    def test_flexible_categories_getitem_auto_initializes_bucket() -> None:
        """Test flexible categories getitem auto initializes bucket."""
        categories = m.Ldif.FlexibleCategories()

        users_entries = categories[c.Ldif.Category.USERS.value]

        tm.that(users_entries, eq=[])
        tm.ok(c.Ldif.Category.USERS.value in categories)

    def test_flexible_categories_setitem_copies_entries(self) -> None:
        """Test flexible categories setitem copies entries."""
        categories = m.Ldif.FlexibleCategories()
        original_entries: MutableSequence[p.Ldif.Entry] = [self._entry("alpha")]

        categories[c.Ldif.Category.USERS.value] = original_entries
        original_entries.append(self._entry("beta"))

        stored_entries = categories[c.Ldif.Category.USERS.value]
        tm.that(len(stored_entries), eq=1)
        tm.that(stored_entries[0].dn_str, eq=c.Tests.ENTRIES_DN_VALID)

    def test_flexible_categories_add_entries_appends_to_existing_bucket(self) -> None:
        """Test flexible categories add entries appends to existing bucket."""
        categories = m.Ldif.FlexibleCategories()

        categories.add_entries(c.Ldif.Category.USERS.value, [self._entry("alpha")])
        categories.add_entries(c.Ldif.Category.USERS.value, [self._entry("beta")])

        stored_entries = categories.get(c.Ldif.Category.USERS.value)
        tm.that(len(stored_entries), eq=2)

    def test_flexible_categories_exposes_mapping_views_and_hash_error(self) -> None:
        """Test flexible categories exposes mapping views and hash error."""
        categories = m.Ldif.FlexibleCategories()
        default_entries = [self._entry("fallback")]

        categories[c.Ldif.Category.GROUPS.value] = [self._entry("groups")]

        tm.that(
            categories.get(c.Ldif.Category.ACL.value, default_entries),
            eq=default_entries,
        )
        tm.that(list(categories.keys()), eq=[c.Ldif.Category.GROUPS.value])
        tm.that(len(list(categories.values())), eq=1)
        tm.that(len(list(categories.items())), eq=1)

        with FlextInfraTestRunner.nodes.raises(TypeError, match="unhashable"):
            _ = hash(categories)

    @staticmethod
    def test_oid_acl_rule_models_carry_typed_subjects() -> None:
        """Test oid acl rule models carry typed subjects."""
        subject = m.Ldif.OidAclSubject(
            subject_type="group",
            value="cn=admins,dc=example",
            permissions=("add", "delete", "browse"),
        )
        rule = m.Ldif.OidAclRule(
            dn="dc=example",
            acl_type="orclaci",
            target_type="entry",
            subjects=(subject,),
            raw_line="orclaci: access to entry by group=...",
        )

        tm.that(rule.acl_type, eq="orclaci")
        tm.that(rule.target_type, eq="entry")
        tm.that(rule.target_attrs, eq="*")
        tm.ok(rule.target_filter is None)
        tm.that(len(rule.subjects), eq=1)
        tm.that(rule.subjects[0].subject_type, eq="group")
        tm.that(rule.subjects[0].permissions, eq=("add", "delete", "browse"))

    @staticmethod
    def test_aci_statement_models_carry_typed_rights() -> None:
        """Test aci statement models carry typed rights."""
        statement = m.Ldif.AciStatement(
            dn="dc=example",
            effect="allow",
            rights=("read", "search", "add", "delete"),
            attrs=m.Ldif.AclAttrSet(names=frozenset({"*"})),
            targetscope="base",
            bind=m.Ldif.AclBindRule(
                include=m.Ldif.AclBindLeaf(
                    kind="groupdn",
                    value="ldap:///cn=admins,dc=example",
                    key="cn=admins,dc=example",
                ),
            ),
            rule="test",
            name="admins Entry by admins",
            origin_dn="dc=example",
            origin_index=1,
            origin_level="orclaci",
        )

        tm.that(statement.targetscope, eq="base")
        tm.ok(statement.targetfilter is None)
        tm.that(statement.rights, eq=("read", "search", "add", "delete"))
        tm.that(statement.bind.include.kind, eq="groupdn")
