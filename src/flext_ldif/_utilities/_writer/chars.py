"""LDIF RFC 2849 character safety utilities.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import flext_ldif


class FlextLdifUtilitiesWriterChars:
    """Classify LDIF value characters per RFC 2849 §2."""

    @staticmethod
    def needs_base64_encoding(value: str, *, check_trailing_space: bool = True) -> bool:
        """Check if value needs base64 encoding per RFC 2849 §2.

        Beyond the SAFE-INIT-CHAR and SAFE-CHAR rules, whitespace in
        ``c.Ldif.BASE64_EDGE_CHARS`` at either edge (a TAB, or a trailing
        SPACE) is encoded so that no reader strips it.

        Returns:
            The resulting ``bool``.

        """
        if not value:
            return False
        if (
            value[0]
            in flext_ldif.c.Ldif.BASE64_START_CHARS
            | flext_ldif.c.Ldif.BASE64_EDGE_CHARS
        ):
            return True
        if check_trailing_space and value[-1] in flext_ldif.c.Ldif.BASE64_EDGE_CHARS:
            return True
        for char in value:
            byte_val = ord(char)
            if (
                byte_val < flext_ldif.c.Ldif.SAFE_CHAR_MIN
                or byte_val > flext_ldif.c.Ldif.SAFE_CHAR_MAX
                or byte_val in flext_ldif.c.Ldif.SAFE_CHAR_EXCLUDE
            ):
                return True
        return False


__all__: list[str] = ["FlextLdifUtilitiesWriterChars"]
