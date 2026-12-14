"""Regression coverage for collection contracts on the public LDIF facade.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import tests
from tests import p


class TestsFlextLdifCollectionNamespaces:
    """Retain root Result search and domain optional-item search independently."""

    @staticmethod
    def test_root_find_preserves_result_contract() -> None:
        """Core search returns a Result for both matches and misses."""
        tests.tm.that(tests.tm.ok(tests.u.find(["selected"], bool)), eq="selected")
        tests.tm.fail(tests.u.find([""], bool))

    @staticmethod
    def test_ldif_find_preserves_optional_item_contract() -> None:
        """Domain search returns the matching item or None."""
        tests.tm.that(tests.u.Ldif.find(["selected"], predicate=bool), eq="selected")
        tests.tm.that(tests.u.Ldif.find([""], predicate=bool), none=True)

    @staticmethod
    def test_collection_helpers_retain_both_public_entry_points() -> None:
        """Separating search does not remove normalization helpers."""
        tests.tm.that(
            tests.u.deduplicate_preserve_order(["a", "a", "b"]), eq=["a", "b"]
        )
        tests.tm.that(
            tests.u.Ldif.deduplicate_preserve_order(["a", "a", "b"]), eq=["a", "b"]
        )
        tests.tm.that(tests.u.normalize_ldif("VALUE"), eq="value")
        tests.tm.that(tests.u.Ldif.normalize_ldif("VALUE"), eq="value")

    @staticmethod
    def test_change_operation_remains_a_callable_model_type() -> None:
        """The type alias preserves normal runtime model construction."""
        operation: p.Ldif.ChangeOperation = tests.m.Ldif.ChangeOperation(
            operation=tests.c.Ldif.ChangeOperation.REPLACE,
            attribute="description",
            values=[],
        )
        tests.tm.that(operation.attribute, eq="description")
        tests.tm.that(operation.operation, eq=tests.c.Ldif.ChangeOperation.REPLACE)
