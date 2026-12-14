"""LDIF DN cleaning and transformation-statistics utilities.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import MutableMapping, MutableSequence
from typing import overload

import flext_ldif
from flext_ldif import p
from flext_ldif._utilities import _dn


class FlextLdifUtilitiesDNClean:
    """Clean DN strings and track transformation statistics."""

    @staticmethod
    def _apply_dn_transformations(
        original_dn: str,
    ) -> tuple[
        str,
        MutableSequence[str],
        MutableMapping[str, bool | str | MutableSequence[str]],
    ]:
        """Apply DN transformations and collect flags.

        Returns:
            The resulting ``tuple[str, MutableSequence[str], MutableMapping[str,
                bool | str | MutableSequence[str]]]``.

        """
        transformations: MutableSequence[str] = []
        empty_warnings: MutableSequence[str] = []
        empty_errors: MutableSequence[str] = []
        flags: MutableMapping[str, bool | str | MutableSequence[str]] = {
            "had_tab_chars": False,
            "had_trailing_spaces": False,
            "had_leading_spaces": False,
            "had_extra_spaces": False,
            "was_base64_encoded": False,
            "had_utf8_chars": False,
            "had_escape_sequences": False,
            "validation_status": "",
            "validation_warnings": empty_warnings,
            "validation_errors": empty_errors,
        }
        result = original_dn
        transform_rules: MutableSequence[tuple[str, str, str, str, str]] = [
            (
                "[\\t\\r\\n\\x0b\\x0c]",
                "[\\t\\r\\n\\x0b\\x0c]",
                " ",
                flext_ldif.c.Ldif.TransformationType.TAB_NORMALIZED,
                "had_tab_chars",
            ),
            (
                "\\s+=",
                "\\s+=",
                "=",
                flext_ldif.c.Ldif.TransformationType.SPACE_CLEANED,
                "had_leading_spaces",
            ),
            (
                "\\s+,",
                "\\s+,",
                ",",
                flext_ldif.c.Ldif.TransformationType.SPACE_CLEANED,
                "had_trailing_spaces",
            ),
            (
                flext_ldif.c.Ldif.DN_TRAILING_BACKSLASH_SPACE,
                flext_ldif.c.Ldif.DN_TRAILING_BACKSLASH_SPACE,
                flext_ldif.c.Ldif.DN_COMMA,
                flext_ldif.c.Ldif.TransformationType.ESCAPE_NORMALIZED,
                "had_escape_sequences",
            ),
            (
                flext_ldif.c.Ldif.DN_SPACES_AROUND_COMMA,
                flext_ldif.c.Ldif.DN_SPACES_AROUND_COMMA,
                flext_ldif.c.Ldif.DN_COMMA,
                flext_ldif.c.Ldif.TransformationType.SPACE_CLEANED,
                "",
            ),
            (
                flext_ldif.c.Ldif.DN_UNNECESSARY_ESCAPES,
                flext_ldif.c.Ldif.DN_UNNECESSARY_ESCAPES,
                "\\1",
                flext_ldif.c.Ldif.TransformationType.ESCAPE_NORMALIZED,
                "",
            ),
            (
                flext_ldif.c.Ldif.DN_MULTIPLE_SPACES,
                flext_ldif.c.Ldif.DN_MULTIPLE_SPACES,
                " ",
                flext_ldif.c.Ldif.TransformationType.SPACE_CLEANED,
                "had_extra_spaces",
            ),
        ]
        for (
            detect_pattern,
            replace_pattern,
            replacement,
            transform_type,
            flag_name,
        ) in transform_rules:
            if flext_ldif.c.Ldif.compile_pattern(detect_pattern).search(result):
                result = flext_ldif.c.Ldif.compile_pattern(replace_pattern).sub(
                    replacement,
                    result,
                )
                transformations.append(transform_type)
                if flag_name:
                    flags[flag_name] = True
        return (result, transformations, flags)

    @staticmethod
    def _statistics_from_flags(
        original_dn: str,
        result: str,
        transformations: MutableSequence[str],
        flags: MutableMapping[str, bool | str | MutableSequence[str]],
    ) -> p.Ldif.DNStatistics:
        """Build the DNStatistics model from transformation flags.

        Returns:
            The resulting ``FlextLdifModels.Ldif.DNStatistics``.

        """
        validation_status_raw = flags.get("validation_status", "")
        validation_status: str = (
            validation_status_raw if isinstance(validation_status_raw, str) else ""
        )
        validation_warnings_raw = flags.get("validation_warnings", [])
        validation_warnings: MutableSequence[str] = (
            list(validation_warnings_raw)
            if isinstance(validation_warnings_raw, list)
            else []
        )
        validation_errors_raw = flags.get("validation_errors", [])
        validation_errors: MutableSequence[str] = (
            list(validation_errors_raw)
            if isinstance(validation_errors_raw, list)
            else []
        )
        return flext_ldif.FlextLdifModels.Ldif.DNStatistics(
            original_dn=original_dn,
            cleaned_dn=result,
            normalized_dn=result,
            transformations=transformations,
            had_tab_chars=bool(flags.get("had_tab_chars", False)),
            had_trailing_spaces=bool(flags.get("had_trailing_spaces", False)),
            had_leading_spaces=bool(flags.get("had_leading_spaces", False)),
            had_extra_spaces=bool(flags.get("had_extra_spaces", False)),
            was_base64_encoded=bool(flags.get("was_base64_encoded", False)),
            had_utf8_chars=bool(flags.get("had_utf8_chars", False)),
            had_escape_sequences=bool(flags.get("had_escape_sequences", False)),
            validation_status=validation_status,
            validation_warnings=validation_warnings,
            validation_errors=validation_errors,
        )

    @overload
    @staticmethod
    def clean_dn(dn: str) -> str: ...

    @overload
    @staticmethod
    def clean_dn(dn: p.Ldif.DN) -> str: ...

    @staticmethod
    def clean_dn(dn: str | p.Ldif.DN) -> str:
        """Clean DN string to fix spacing and escaping issues.

        Returns:
            The resulting ``str``.

        """
        dn_str = _dn.FlextLdifUtilitiesDNParse.resolve_dn_value(dn)
        if not dn_str:
            return dn_str
        patterns = [
            ("[\\t\\r\\n\\x0b\\x0c]", " "),
            ("\\s+=", "="),
            (flext_ldif.c.Ldif.DN_TRAILING_BACKSLASH_SPACE, flext_ldif.c.Ldif.DN_COMMA),
            ("\\s+,", ","),
            (flext_ldif.c.Ldif.DN_SPACES_AROUND_COMMA, flext_ldif.c.Ldif.DN_COMMA),
            (flext_ldif.c.Ldif.DN_UNNECESSARY_ESCAPES, "\\1"),
            (flext_ldif.c.Ldif.DN_MULTIPLE_SPACES, " "),
        ]
        try:
            result = dn_str
            for pattern, replacement in patterns:
                result = flext_ldif.c.Ldif.compile_pattern(pattern).sub(
                    replacement, result
                )
        except flext_ldif.c.Ldif.EXC_LDIF_PARSE:
            return dn_str
        else:
            return result

    @staticmethod
    def clean_dn_with_statistics(
        dn: str,
    ) -> tuple[str, p.Ldif.DNStatistics]:
        r"""Clean DN and track all transformations with statistics.

        Returns both cleaned DN and complete transformation history
        for diagnostic and audit purposes.

        Args:
            dn: DN string or DN t.JsonValue

        Returns:
            Tuple of (cleaned_dn, DNStatistics with transformation history)

        Example:
            cleaned_dn, stats = FlextLdifUtilitiesDN.clean_dn_with_statistics(
                "cn=test  ,\\tdc=example,dc=com"
            )

        """
        original_dn = _dn.FlextLdifUtilitiesDNParse.resolve_dn_value(dn)
        if not original_dn:
            stats_domain = flext_ldif.FlextLdifModels.Ldif.DNStatistics.create_minimal(
                original_dn
            )
            stats = flext_ldif.FlextLdifModels.Ldif.DNStatistics.model_validate(
                stats_domain.model_dump(),
            )
            return (original_dn, stats)
        result, transformations, flags = (
            FlextLdifUtilitiesDNClean._apply_dn_transformations(
                original_dn,
            )
        )
        stats_domain = FlextLdifUtilitiesDNClean._statistics_from_flags(
            original_dn,
            result,
            transformations,
            flags,
        )
        return (result, stats_domain)


__all__: list[str] = ["FlextLdifUtilitiesDNClean"]
