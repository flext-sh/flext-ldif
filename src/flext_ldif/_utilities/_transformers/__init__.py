# AUTO-GENERATED FILE — Regenerate with: make check
"""Flext Ldif. Utilities. Transformers package.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_core.lazy import install_lazy_exports

if TYPE_CHECKING:
    from flext_ldif._utilities._transformers.attrs import (
        FlextLdifUtilitiesTransformersAttrs,
    )
    from flext_ldif._utilities._transformers.dn import FlextLdifUtilitiesTransformersDn


_LAZY_IMPORTS: dict[str, str | tuple[str, str]] = {
    "FlextLdifUtilitiesTransformersAttrs": ".attrs",
    "FlextLdifUtilitiesTransformersDn": ".dn",
}
__all__ = ("FlextLdifUtilitiesTransformersAttrs", "FlextLdifUtilitiesTransformersDn")

install_lazy_exports(__name__, globals(), _LAZY_IMPORTS)
