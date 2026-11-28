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


__all__: tuple[str, ...] = ("FlextLdifTypesBase", "FlextLdifTypesDomain")

install_lazy_exports(
    __name__,
    globals(),
    {"FlextLdifTypesBase": ".base", "FlextLdifTypesDomain": ".domain"},
    public_exports=__all__,
    deferred_members=(
        "FlextLdifTypesBase",
        "FlextLdifTypesDomain",
    ),
)
