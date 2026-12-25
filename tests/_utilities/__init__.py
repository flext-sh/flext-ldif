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
    from tests._utilities.utilities_schema import TestsSchemaAclAssertionsMixin


_LAZY_IMPORTS: dict[str, str | tuple[str, str]] = {
    "TestsFlextLdifEntryBuilders": ".utilities_entries",
    "TestsFlextLdifLdapClient": ".utilities_ldap",
    "TestsSchemaAclAssertionsMixin": ".utilities_schema",
}
__all__ = (
    "TestsFlextLdifEntryBuilders",
    "TestsFlextLdifLdapClient",
    "TestsSchemaAclAssertionsMixin",
)

install_lazy_exports(__name__, globals(), _LAZY_IMPORTS)
