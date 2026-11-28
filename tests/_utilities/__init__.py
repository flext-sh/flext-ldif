# AUTO-GENERATED FILE — Regenerate with: make check
"""Tests. Utilities package.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_core.lazy import install_lazy_exports

if TYPE_CHECKING:
    from tests._utilities.utilities_entries import TestsFlextLdifEntryBuilders
    from tests._utilities.utilities_ldap import TestsFlextLdifLdapClient
    from tests._utilities.utilities_schema import (
        PARSE_DISPATCH,
        TestsFlextLdifSchemaExpectations,
        TestsSchemaAclAssertionsMixin,
        assert_field_eq,
        assert_must_contain,
    )


__all__: tuple[str, ...] = (
    "PARSE_DISPATCH",
    "TestsFlextLdifEntryBuilders",
    "TestsFlextLdifLdapClient",
    "TestsFlextLdifSchemaExpectations",
    "TestsSchemaAclAssertionsMixin",
    "assert_field_eq",
    "assert_must_contain",
)

install_lazy_exports(
    __name__,
    globals(),
    {
        "PARSE_DISPATCH": ".utilities_schema",
        "TestsFlextLdifEntryBuilders": ".utilities_entries",
        "TestsFlextLdifLdapClient": ".utilities_ldap",
        "TestsFlextLdifSchemaExpectations": ".utilities_schema",
        "TestsSchemaAclAssertionsMixin": ".utilities_schema",
        "assert_field_eq": ".utilities_schema",
        "assert_must_contain": ".utilities_schema",
    },
    public_exports=__all__,
    deferred_members=(
        "TestsFlextLdifEntryBuilders",
        "TestsFlextLdifLdapClient",
        "TestsSchemaAclAssertionsMixin",
    ),
)
