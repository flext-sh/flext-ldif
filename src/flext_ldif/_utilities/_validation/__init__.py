# AUTO-GENERATED FILE — Regenerate with: make check
"""Flext Ldif. Utilities. Validation package.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_core.lazy import install_lazy_exports

if TYPE_CHECKING:
    from flext_ldif._utilities._validation.ldif_value import (
        FlextLdifUtilitiesValidationLdifValue,
    )
    from flext_ldif._utilities._validation.rfc import FlextLdifUtilitiesValidationRfc


_LAZY_IMPORTS: dict[str, str | tuple[str, str]] = {
    "FlextLdifUtilitiesValidationLdifValue": ".ldif_value",
    "FlextLdifUtilitiesValidationRfc": ".rfc",
}
__all__ = ("FlextLdifUtilitiesValidationLdifValue", "FlextLdifUtilitiesValidationRfc")

install_lazy_exports(__name__, globals(), _LAZY_IMPORTS)
