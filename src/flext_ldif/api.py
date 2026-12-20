"""Public MRO composition for the LDIF service facade.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from flext_ldif.services import FlextLdifFacade


class FlextLdif(FlextLdifFacade):
    """Public LDIF operations composed from their service owners."""

    __init__ = FlextLdifFacade.__init__


ldif: FlextLdif
"""The process-wide ldif facade singleton; resolved on first read."""


def __getattr__(name: str) -> FlextLdif:
    """Resolve the ldif singleton only when it is read.

    Returns:
        The validated process-wide singleton.

    Raises:
        AttributeError: For any other name.

    """
    if name == "ldif":
        return FlextLdif.fetch_global()
    raise AttributeError(name)


__all__: list[str] = ["FlextLdif", "ldif"]
