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


_LAZY_IMPORTS: dict[str, str | tuple[str, str]] = {
    "PARSE_DISPATCH": ".utilities_schema",
    "TestsFlextLdifEntryBuilders": ".utilities_entries",
    "TestsFlextLdifLdapClient": ".utilities_ldap",
    "TestsFlextLdifSchemaExpectations": ".utilities_schema",
    "TestsSchemaAclAssertionsMixin": ".utilities_schema",
    "assert_field_eq": ".utilities_schema",
    "assert_must_contain": ".utilities_schema",
}
__all__ = (
    "PARSE_DISPATCH",
    "TestsFlextLdifEntryBuilders",
    "TestsFlextLdifLdapClient",
    "TestsFlextLdifSchemaExpectations",
    "TestsSchemaAclAssertionsMixin",
    "assert_field_eq",
    "assert_must_contain",
)

install_lazy_exports(__name__, globals(), _LAZY_IMPORTS)
