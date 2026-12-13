# AUTO-GENERATED FILE — Regenerate with: make check
"""Flext Ldif. Utilities. Server package.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_core.lazy import install_lazy_exports

if TYPE_CHECKING:
    from flext_ldif._utilities._server.config import FlextLdifUtilitiesServerConfig
    from flext_ldif._utilities._server.detect import FlextLdifUtilitiesServerDetect
    from flext_ldif._utilities._server.server_type import (
        FlextLdifUtilitiesServerServerType,
    )


_LAZY_IMPORTS: dict[str, str | tuple[str, str]] = {
    "FlextLdifUtilitiesServerConfig": ".config",
    "FlextLdifUtilitiesServerDetect": ".detect",
    "FlextLdifUtilitiesServerServerType": ".server_type",
}
__all__ = (
    "FlextLdifUtilitiesServerConfig",
    "FlextLdifUtilitiesServerDetect",
    "FlextLdifUtilitiesServerServerType",
)

install_lazy_exports(__name__, globals(), _LAZY_IMPORTS)
