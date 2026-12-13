# AUTO-GENERATED FILE — Regenerate with: make check
"""Flext Ldif. Utilities. Object Class package.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_core.lazy import install_lazy_exports

if TYPE_CHECKING:
    from flext_ldif._utilities._object_class.fix import FlextLdifUtilitiesObjectClassFix


_LAZY_IMPORTS: dict[str, str | tuple[str, str]] = {
    "FlextLdifUtilitiesObjectClassFix": ".fix",
}
__all__ = ("FlextLdifUtilitiesObjectClassFix",)

install_lazy_exports(__name__, globals(), _LAZY_IMPORTS)
