# AUTO-GENERATED FILE — Regenerate with: make check
"""Flext Ldif. Typings package.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_core.lazy import install_lazy_exports

if TYPE_CHECKING:
    from flext_ldif._typings.base import FlextLdifTypesBase
    from flext_ldif._typings.domain import FlextLdifTypesDomain


_LAZY_IMPORTS: dict[str, str | tuple[str, str]] = {
    "FlextLdifTypesBase": ".base",
    "FlextLdifTypesDomain": ".domain",
}
__all__ = ("FlextLdifTypesBase", "FlextLdifTypesDomain")

install_lazy_exports(__name__, globals(), _LAZY_IMPORTS)
