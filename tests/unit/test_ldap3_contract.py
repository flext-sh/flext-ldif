"""Unit tests for the structural contracts over native ldap3 objects.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from tests import tm, u


class TestsFlextLdifLdap3Contract:
    """Native ldap3 objects satisfy the contracts this library publishes."""

    @staticmethod
    def test_native_entry_is_read_through_the_contract() -> None:
        """An entry that ldap3 built answers its DN and one attribute by name."""
        entry_dn = "cn=reader,dc=example,dc=com"
        entry = u.Tests.native_ldap3_entry(
            entry_dn,
            {"objectClass": ["person"], "cn": ["reader"], "sn": ["contract"]},
        )
        tm.that(entry.entry_dn, eq=entry_dn)
        tm.that(list(entry["sn"].values), eq=["contract"])
