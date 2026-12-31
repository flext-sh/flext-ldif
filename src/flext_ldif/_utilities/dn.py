# AUTO-GENERATED FILE — Regenerate with: make check
"""Extracted facade class from FlextLdifUtilities.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING, overload

from flext_ldif import c

if TYPE_CHECKING:
    from collections.abc import MutableMapping, MutableSequence, Sequence
    from pathlib import Path

    from flext_ldif import p, t


class _FlextLdifUtilitiesDNChars:
    """Calls to ``FlextLdifUtilitiesDNChars``."""

    @staticmethod
    def lutf1_char(char: str) -> bool:
        """Check if char is valid LUTF1 (lead char) per RFC 4514.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._dn import FlextLdifUtilitiesDNChars

        part = FlextLdifUtilitiesDNChars
        return part.lutf1_char(char)

    @staticmethod
    def sutf1_char(char: str) -> bool:
        """Check if char is valid SUTF1 (string char) per RFC 4514.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._dn import FlextLdifUtilitiesDNChars

        part = FlextLdifUtilitiesDNChars
        return part.sutf1_char(char)

    @staticmethod
    def tutf1_char(char: str) -> bool:
        """Check if char is valid TUTF1 (trail char) per RFC 4514.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._dn import FlextLdifUtilitiesDNChars

        part = FlextLdifUtilitiesDNChars
        return part.tutf1_char(char)

    @staticmethod
    def utfmb_char(char: str) -> bool:
        """Check if char is UTFMB, a multibyte UTF-8 character (RFC 4514 §3).

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._dn import FlextLdifUtilitiesDNChars

        part = FlextLdifUtilitiesDNChars
        return part.utfmb_char(char)

    @staticmethod
    def valid_dn_string(
        value: str,
        *,
        strict: bool = True,
    ) -> tuple[bool, MutableSequence[str]]:
        """Validate DN attribute value per RFC 4514 string production.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._dn import FlextLdifUtilitiesDNChars

        part = FlextLdifUtilitiesDNChars
        return part.valid_dn_string(value, strict=strict)


class _FlextLdifUtilitiesDNClean:
    """Calls to ``FlextLdifUtilitiesDNClean``."""

    @staticmethod
    @overload
    def clean_dn(dn: str) -> str: ...

    @staticmethod
    @overload
    def clean_dn(dn: p.Ldif.DN) -> str: ...

    @staticmethod
    def clean_dn(dn: str | p.Ldif.DN) -> str:
        """Clean DN string to fix spacing and escaping issues.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._dn import FlextLdifUtilitiesDNClean

        part = FlextLdifUtilitiesDNClean
        return part.clean_dn(dn)

    @staticmethod
    def clean_dn_with_statistics(
        dn: str,
    ) -> tuple[str, p.Ldif.DNStatistics]:
        """Clean DN and track all transformations with statistics.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._dn import FlextLdifUtilitiesDNClean

        part = FlextLdifUtilitiesDNClean
        return part.clean_dn_with_statistics(dn)


class _FlextLdifUtilitiesDNEscape:
    """Calls to ``FlextLdifUtilitiesDNEscape``."""

    @staticmethod
    def esc(value: str) -> str:
        """Escape special characters in DN value per RFC 4514 Section 2.4.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._dn import FlextLdifUtilitiesDNEscape

        part = FlextLdifUtilitiesDNEscape
        return part.esc(value)

    @staticmethod
    def unesc(value: str) -> str:
        """Unescape special characters in DN value per RFC 4514 Section 3.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._dn import FlextLdifUtilitiesDNEscape

        part = FlextLdifUtilitiesDNEscape
        return part.unesc(value)


class _FlextLdifUtilitiesDNHierarchy:
    """Calls to ``FlextLdifUtilitiesDNHierarchy``."""

    @staticmethod
    def hierarchy_key(dn: str) -> tuple[int, str]:
        """Order key placing parents before children, then siblings by name.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._dn import FlextLdifUtilitiesDNHierarchy

        part = FlextLdifUtilitiesDNHierarchy
        return part.hierarchy_key(dn)

    @staticmethod
    def under_base(dn: str | None, base_dn: str | None) -> bool:
        """Check if DN is under base DN (hierarchical check).

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._dn import FlextLdifUtilitiesDNHierarchy

        part = FlextLdifUtilitiesDNHierarchy
        return part.under_base(dn, base_dn)


class _FlextLdifUtilitiesDNNormalize:
    """Calls to ``FlextLdifUtilitiesDNNormalize``."""

    @staticmethod
    def compare_dns(dn1: str | None, dn2: str | None) -> p.Result[int]:
        """Compare two DNs per RFC 4514 (case-insensitive).

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._dn import FlextLdifUtilitiesDNNormalize

        part = FlextLdifUtilitiesDNNormalize
        return part.compare_dns(dn1, dn2)

    @staticmethod
    def dn_key(dn: str) -> p.Result[str]:
        """Build the established case-insensitive DN identity, sorting RDN AVAs.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._dn import FlextLdifUtilitiesDNNormalize

        part = FlextLdifUtilitiesDNNormalize
        return part.dn_key(dn)

    @staticmethod
    @overload
    def norm(dn: str) -> p.Result[str]: ...

    @staticmethod
    @overload
    def norm(dn: p.Ldif.DN) -> p.Result[str]: ...

    @staticmethod
    @overload
    def norm(dn: None) -> p.Result[str]: ...

    @staticmethod
    def norm(dn: str | p.Ldif.DN | None) -> p.Result[str]:
        """Normalize DN per RFC 4514 (lowercase attrs, preserve values).

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._dn import FlextLdifUtilitiesDNNormalize

        part = FlextLdifUtilitiesDNNormalize
        return part.norm(dn)

    @staticmethod
    def norm_or_fallback(
        dn: str | None,
        *,
        fallback: c.Ldif.NormalizeFallback = c.Ldif.NormalizeFallback.LOWER,
    ) -> str:
        """Normalize DN or return fallback if normalization fails.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._dn import FlextLdifUtilitiesDNNormalize

        part = FlextLdifUtilitiesDNNormalize
        return part.norm_or_fallback(dn, fallback=fallback)


class _FlextLdifUtilitiesDNParse:
    """Calls to ``FlextLdifUtilitiesDNParse``."""

    @staticmethod
    @overload
    def parse_dn(dn: str) -> p.Result[t.MutableStrPairSequence]: ...

    @staticmethod
    @overload
    def parse_dn(dn: p.Ldif.DN) -> p.Result[t.MutableStrPairSequence]: ...

    @staticmethod
    @overload
    def parse_dn(dn: None) -> p.Result[t.MutableStrPairSequence]: ...

    @staticmethod
    def parse_dn(
        dn: str | p.Ldif.DN | None,
    ) -> p.Result[t.MutableStrPairSequence]:
        """Parse DN into RFC 4514 components (attr, value pairs).

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._dn import FlextLdifUtilitiesDNParse

        part = FlextLdifUtilitiesDNParse
        return part.parse_dn(dn)

    @staticmethod
    def resolve_dn_value(dn: p.Ldif.DN | str) -> str:
        """Extract DN string value from DN model or string (public utility method).

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._dn import FlextLdifUtilitiesDNParse

        part = FlextLdifUtilitiesDNParse
        return part.resolve_dn_value(dn)

    @staticmethod
    @overload
    def split(dn: str) -> MutableSequence[str]: ...

    @staticmethod
    @overload
    def split(dn: p.Ldif.DN) -> MutableSequence[str]: ...

    @staticmethod
    def split(dn: str | p.Ldif.DN) -> MutableSequence[str]:
        """Split DN string into individual RDN components per RFC 4514.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._dn import FlextLdifUtilitiesDNParse

        part = FlextLdifUtilitiesDNParse
        return part.split(dn)


class _FlextLdifUtilitiesDNRdn:
    """Calls to ``FlextLdifUtilitiesDNRdn``."""

    @staticmethod
    def parse_rdn(rdn: str) -> p.Result[t.MutableStrPairSequence]:
        """Parse one RDN, preserving its AVAs and decoded UTF-8 values.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._dn import FlextLdifUtilitiesDNRdn

        part = FlextLdifUtilitiesDNRdn
        return part.parse_rdn(rdn)

    @staticmethod
    def parse_rdns(dn: str) -> p.Result[Sequence[t.StrPairSequence]]:
        """Parse every RDN of one DN through a single native parse.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._dn import FlextLdifUtilitiesDNRdn

        part = FlextLdifUtilitiesDNRdn
        return part.parse_rdns(dn)


class _FlextLdifUtilitiesDNRebase:
    """Calls to ``FlextLdifUtilitiesDNRebase``."""

    @staticmethod
    def transform_entry_base_dn(
        entry: p.Ldif.Entry,
        source_dn: str,
        target_dn: str,
        dn_valued_attributes: frozenset[str] | None = None,
    ) -> p.Ldif.Entry:
        """Transform an entry's DN and DN-valued attributes from source to target base.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._dn import FlextLdifUtilitiesDNRebase

        part = FlextLdifUtilitiesDNRebase
        return part.transform_entry_base_dn(
            entry, source_dn, target_dn, dn_valued_attributes
        )


class _FlextLdifUtilitiesDNTransform:
    """Calls to ``FlextLdifUtilitiesDNTransform``."""

    @staticmethod
    @overload
    def transform_dn_attribute(value: str, source_dn: str, target_dn: str) -> str: ...

    @staticmethod
    @overload
    def transform_dn_attribute(
        value: p.Ldif.DN,
        source_dn: str,
        target_dn: str,
    ) -> str: ...

    @staticmethod
    def transform_dn_attribute(
        value: str | p.Ldif.DN,
        source_dn: str,
        target_dn: str,
    ) -> str:
        """Transform a single DN attribute value by replacing base DN.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._dn import FlextLdifUtilitiesDNTransform

        part = FlextLdifUtilitiesDNTransform
        return part.transform_dn_attribute(value, source_dn, target_dn)

    @staticmethod
    def transform_ldif_files_in_directory(
        ldif_dir: str | Path,
        source_basedn: str,
        target_basedn: str,
    ) -> MutableMapping[str, int | MutableSequence[str]]:
        """Transform base DN in all LDIF files in a directory.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._dn import FlextLdifUtilitiesDNTransform

        part = FlextLdifUtilitiesDNTransform
        return part.transform_ldif_files_in_directory(
            ldif_dir, source_basedn, target_basedn
        )


class _FlextLdifUtilitiesDNValidate:
    """Calls to ``FlextLdifUtilitiesDNValidate``."""

    @staticmethod
    def validate_dn(dn: str | p.Ldif.DN) -> bool:
        """Validate DN format according to RFC 4514.

        Returns:
            The result of the part.

        """
        from flext_ldif._utilities._dn import FlextLdifUtilitiesDNValidate

        part = FlextLdifUtilitiesDNValidate
        return part.validate_dn(dn)


class FlextLdifUtilitiesDN(
    _FlextLdifUtilitiesDNChars,
    _FlextLdifUtilitiesDNClean,
    _FlextLdifUtilitiesDNEscape,
    _FlextLdifUtilitiesDNHierarchy,
    _FlextLdifUtilitiesDNNormalize,
    _FlextLdifUtilitiesDNParse,
    _FlextLdifUtilitiesDNRdn,
    _FlextLdifUtilitiesDNRebase,
    _FlextLdifUtilitiesDNTransform,
    _FlextLdifUtilitiesDNValidate,
):
    """Facade for dn utilities."""


__all__: list[str] = ["FlextLdifUtilitiesDN"]
