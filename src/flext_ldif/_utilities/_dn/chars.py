"""RFC 4514 DN character classification utilities.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import MutableSequence

import flext_ldif


class FlextLdifUtilitiesDNChars:
    """Classify DN characters per RFC 4514 LUTF1/TUTF1/SUTF1 productions."""

    @classmethod
    def _is_rfc_char_class(cls, char: str, excluded: frozenset[int]) -> bool:
        """Check one character against the shared safe range and an exclusion set.

        Returns:
            The resulting ``bool``.

        """
        if not char or len(char) != 1:
            return False
        code = ord(char)
        if (
            code < flext_ldif.c.Ldif.SAFE_CHAR_MIN
            or code > flext_ldif.c.Ldif.SAFE_CHAR_MAX
        ):
            return False
        return code not in excluded

    @classmethod
    def lutf1_char(cls, char: str) -> bool:
        """Check if char is valid LUTF1 (lead char) per RFC 4514.

        Returns:
            The resulting ``bool``.

        """
        return cls._is_rfc_char_class(char, flext_ldif.c.Ldif.DN_LUTF1_EXCLUDE)

    @classmethod
    def sutf1_char(cls, char: str) -> bool:
        """Check if char is valid SUTF1 (string char) per RFC 4514.

        Returns:
            The resulting ``bool``.

        """
        return cls._is_rfc_char_class(char, flext_ldif.c.Ldif.DN_SUTF1_EXCLUDE)

    @classmethod
    def tutf1_char(cls, char: str) -> bool:
        """Check if char is valid TUTF1 (trail char) per RFC 4514.

        Returns:
            The resulting ``bool``.

        """
        return cls._is_rfc_char_class(char, flext_ldif.c.Ldif.DN_TUTF1_EXCLUDE)

    @staticmethod
    def utfmb_char(char: str) -> bool:
        """Check if char is UTFMB, a multibyte UTF-8 character (RFC 4514 §3).

        RFC 4514 admits UTFMB as lead, string and trail character.

        Returns:
            The resulting ``bool``.

        """
        return len(char) == 1 and ord(char) > flext_ldif.c.Ldif.SAFE_CHAR_MAX

    @classmethod
    def valid_dn_string(
        cls,
        value: str,
        *,
        strict: bool = True,
    ) -> tuple[bool, MutableSequence[str]]:
        """Validate DN attribute value per RFC 4514 string production.

        Returns:
            The resulting ``tuple[bool, MutableSequence[str]]``.

        """
        errors: MutableSequence[str] = []
        if not value:
            return (True, errors)
        if len(value) == 1:
            if not (cls.lutf1_char(value) or cls.utfmb_char(value)) and strict:
                errors.append(f"Invalid lead character: {value!r}")
            return (not errors, errors)
        is_escaped_lead = value[0] == "\\" and len(value) > 1
        is_bad_lead = not (cls.lutf1_char(value[0]) or cls.utfmb_char(value[0])) and (
            not is_escaped_lead
        )
        if is_bad_lead and strict:
            errors.append(f"Invalid lead character: {value[0]!r}")
        min_len_for_escape = flext_ldif.c.Ldif.MIN_DN_LENGTH
        is_escaped_trail = len(value) >= min_len_for_escape and value[-2] == "\\"
        is_bad_trail = not (
            cls.tutf1_char(value[-1]) or cls.utfmb_char(value[-1])
        ) and (not is_escaped_trail)
        if is_bad_trail and strict:
            errors.append(f"Invalid trail character: {value[-1]!r}")
        for i, char in enumerate(value[1:-1], start=1):
            if cls.sutf1_char(char) or cls.utfmb_char(char):
                continue
            is_escape_char = char == "\\"
            is_after_escape = i > 0 and value[i - 1] == "\\"
            if not is_escape_char and (not is_after_escape) and strict:
                errors.append(f"Invalid character at position {i}: {char!r}")
        return (not errors, errors)


__all__: list[str] = ["FlextLdifUtilitiesDNChars"]
