"""LDIF entry boolean attribute conversion utilities.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import MutableSequence
from typing import TYPE_CHECKING

import flext_ldif
from flext_ldif import t

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence


class FlextLdifUtilitiesEntryBoolean:
    """Convert boolean attribute values between textual formats."""

    @staticmethod
    def _raw_value_items(
        attr_raw_values: MutableSequence[str] | MutableSequence[bytes] | str | bytes,
    ) -> Sequence[str | bytes]:
        """Normalize a scalar or sequence attribute payload into items.

        Returns:
            The resulting ``Sequence[str | bytes]``.

        """
        if isinstance(attr_raw_values, str | bytes):
            return [attr_raw_values]
        return attr_raw_values

    @staticmethod
    def _decode_raw_value(raw_item: str | bytes) -> str:
        """Decode a raw value to text, replacing undecodable bytes.

        Returns:
            The resulting ``str``.

        """
        if isinstance(raw_item, bytes):
            return raw_item.decode(
                flext_ldif.c.Ldif.DEFAULT_ENCODING,
                errors=flext_ldif.c.MergeStrategy.REPLACE,
            )
        return raw_item

    @staticmethod
    def _convert_boolean_value(
        normalized_value: str, format_pair: tuple[str, ...]
    ) -> str:
        """Convert one value according to the source/target format pair.

        Only the two tokens of the source format are converted. Any other value
        is returned unchanged, never coerced to false, so the destination
        schema rejects it instead of the conversion silently rewriting it.

        Returns:
            The resulting ``str``.

        """
        rfc_true = flext_ldif.c.ParserBooleanToken.TRUE.upper()
        rfc_false = flext_ldif.c.ParserBooleanToken.FALSE.upper()
        match format_pair, normalized_value.upper():
            case ("0/1", "TRUE/FALSE"), flext_ldif.c.ParserBooleanToken.ONE:
                return rfc_true
            case ("0/1", "TRUE/FALSE"), flext_ldif.c.ParserBooleanToken.ZERO:
                return rfc_false
            case ("TRUE/FALSE", "0/1"), token if token == rfc_true:
                return flext_ldif.c.ParserBooleanToken.ONE
            case ("TRUE/FALSE", "0/1"), token if token == rfc_false:
                return flext_ldif.c.ParserBooleanToken.ZERO
            case _:
                return normalized_value

    @staticmethod
    def convert_boolean_attributes(
        attributes: Mapping[
            str,
            MutableSequence[str] | MutableSequence[bytes] | str | bytes,
        ],
        boolean_attr_names: set[str],
        *,
        source_format: str = "0/1",
        target_format: str = "TRUE/FALSE",
    ) -> t.MutableStrSequenceMapping:
        """Convert boolean attribute values between formats.

        Returns:
            The resulting ``t.MutableStrSequenceMapping``.

        """
        result: t.MutableStrSequenceMapping = {}
        format_pair = (source_format, target_format)
        normalized_boolean_names = {
            attr_name.lower() for attr_name in boolean_attr_names
        }
        for attr_name in attributes:
            str_values: MutableSequence[str] = []
            for raw_item in FlextLdifUtilitiesEntryBoolean._raw_value_items(
                attributes[attr_name],
            ):
                normalized_value = FlextLdifUtilitiesEntryBoolean._decode_raw_value(
                    raw_item,
                )
                if attr_name.lower() in normalized_boolean_names:
                    normalized_value = (
                        FlextLdifUtilitiesEntryBoolean._convert_boolean_value(
                            normalized_value,
                            format_pair,
                        )
                    )
                str_values.append(normalized_value)
            result[attr_name] = str_values
        return result


__all__: list[str] = ["FlextLdifUtilitiesEntryBoolean"]
