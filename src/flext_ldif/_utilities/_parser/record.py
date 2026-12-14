"""LDIF record parsing utilities.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import MutableMapping, MutableSequence
from typing import TYPE_CHECKING

import flext_ldif
from flext_ldif import _models, c, p, t
from flext_ldif._models import FlextLdifModelsDomainEntryControl
from flext_ldif._utilities import _parser

if TYPE_CHECKING:
    from typing import ClassVar


class FlextLdifUtilitiesParserRecord:
    """Parse a single unfolded LDIF record into an Entry model."""

    _MODIFY_OPS: ClassVar[MutableMapping[str, c.Ldif.ChangeOperation]] = {
        "add": c.Ldif.ChangeOperation.ADD,
        "delete": c.Ldif.ChangeOperation.DELETE,
        c.MergeStrategy.REPLACE: c.Ldif.ChangeOperation.REPLACE,
        "increment": c.Ldif.ChangeOperation.INCREMENT,
    }

    class _RecordState:
        """Mutable accumulation state for one LDIF record parse."""

        dn: str
        attrs: t.MutableStrSequenceMapping
        attribute_metadata: MutableMapping[str, t.MutableAttributeMapping]
        comments: MutableSequence[str]
        raw_record_lines: MutableSequence[str]
        controls: MutableSequence[FlextLdifModelsDomainEntryControl.Control]
        change_operations: MutableSequence[p.Ldif.ChangeOperation]
        current_change_operation: p.Ldif.ChangeOperation | None
        changetype: c.Ldif.ChangeType | None
        record_kind: c.Ldif.RecordKind
        newrdn: str | None
        deleteoldrdn: bool | None
        newsuperior: str | None
        dn_was_base64: bool
        has_dn: bool

        def __init__(self) -> None:
            """Initialize an empty record state."""
            self.dn = ""
            self.attrs: t.MutableStrSequenceMapping = {}
            self.attribute_metadata: MutableMapping[
                str,
                t.MutableAttributeMapping,
            ] = {}
            self.comments: MutableSequence[str] = []
            self.raw_record_lines: MutableSequence[str] = []
            self.controls: MutableSequence[
                FlextLdifModelsDomainEntryControl.Control
            ] = []
            self.change_operations: MutableSequence[p.Ldif.ChangeOperation] = []
            self.current_change_operation: p.Ldif.ChangeOperation | None = None
            self.changetype: c.Ldif.ChangeType | None = None
            self.record_kind = c.Ldif.RecordKind.CONTENT
            self.newrdn: str | None = None
            self.deleteoldrdn: bool | None = None
            self.newsuperior: str | None = None
            self.dn_was_base64 = False
            self.has_dn = False

    class _DecodedValue:
        """One decoded LDIF value with its origin and raw payload."""

        __slots__ = ("raw_value", "value", "value_origin")

        def __init__(
            self,
            value: str,
            value_origin: c.Ldif.ValueOrigin,
            raw_value: str | None,
        ) -> None:
            """Bind the decode result.

            Args:
                value: The decoded value payload.
                value_origin: The origin annotation of the payload.
                raw_value: The raw base64 payload when the value was encoded.

            """
            self.value = value
            self.value_origin = value_origin
            self.raw_value = raw_value

    @staticmethod
    def finalize_change_operation(
        current_op: p.Ldif.ChangeOperation | None,
        change_operations: MutableSequence[p.Ldif.ChangeOperation],
    ) -> None:
        """Append a pending modify block when present."""
        if current_op is not None:
            change_operations.append(current_op)

    @classmethod
    def _handle_changetype_line(
        cls,
        state: FlextLdifUtilitiesParserRecord._RecordState,
        value: str,
    ) -> None:
        """Consume a changetype line, tolerating unknown change types."""
        normalized_change_type = value.strip(" ").lower()
        try:
            state.changetype = c.Ldif.ChangeType(normalized_change_type)
        except ValueError:
            state.changetype = None
        else:
            state.record_kind = c.Ldif.RecordKind.CHANGE

    @classmethod
    def _apply_moddn_field(
        cls,
        state: FlextLdifUtilitiesParserRecord._RecordState,
        key_lower: str,
        value: str,
    ) -> bool:
        """Apply a moddn/modrdn payload field.

        Returns:
            Whether the field was consumed.

        """
        if state.changetype not in {
            c.Ldif.ChangeType.MODDN,
            c.Ldif.ChangeType.MODRDN,
        }:
            return False
        if key_lower == "newrdn":
            state.newrdn = _parser.FlextLdifUtilitiesParserValues.decode_value(value)[0]
            return True
        if key_lower == "deleteoldrdn":
            state.deleteoldrdn = value.strip(c.Ldif.VALUE_FILL).lower() in {
                c.ParserBooleanToken.ONE,
                c.ParserBooleanToken.TRUE,
                c.ParserBooleanToken.YES,
            }
            return True
        if key_lower == "newsuperior":
            state.newsuperior = (_parser.FlextLdifUtilitiesParserValues).decode_value(
                value
            )[0]
            return True
        return False

    @classmethod
    def _apply_modify_field(
        cls,
        state: FlextLdifUtilitiesParserRecord._RecordState,
        key: str,
        decoded: _DecodedValue,
    ) -> str | None:
        """Apply a modify block line and resolve the attribute name to store.

        Returns:
            The attribute name under which the value belongs, or ``None``
            when the line opened a new operation and nothing is stored.

        """
        key_lower = key.lower()
        if key_lower in FlextLdifUtilitiesParserRecord._MODIFY_OPS:
            cls.finalize_change_operation(
                state.current_change_operation,
                state.change_operations,
            )
            state.current_change_operation = (
                flext_ldif.FlextLdifModels.Ldif.ChangeOperation(
                    operation=FlextLdifUtilitiesParserRecord._MODIFY_OPS[key_lower],
                    attribute=decoded.value,
                )
            )
            return None
        if state.current_change_operation is not None:
            operation = state.current_change_operation
            state.current_change_operation = operation.model_copy(
                update={
                    "values": [
                        *operation.values,
                        (
                            _models.FlextLdifModelsDomainEntryChangeOperationValue
                        ).ChangeOperationValue(
                            value=decoded.value,
                            value_origin=decoded.value_origin,
                            raw_value=decoded.raw_value,
                        ),
                    ],
                },
            )
            return operation.attribute
        return key

    @staticmethod
    def _store_attribute(
        state: FlextLdifUtilitiesParserRecord._RecordState,
        attribute_name: str,
        decoded: _DecodedValue,
    ) -> None:
        """Store one attribute value with its origin and raw payload metadata.

        Attribute names are case-insensitive (RFC 4512 §2.5): a later spelling
        appends to the attribute under the record's first spelling.
        """
        attribute_name = next(
            (name for name in state.attrs if name.lower() == attribute_name.lower()),
            attribute_name,
        )
        state.attrs.setdefault(attribute_name, []).append(decoded.value)
        metadata = state.attribute_metadata.setdefault(attribute_name, {})
        value_origins = metadata.setdefault("value_origins", [])
        if isinstance(value_origins, list):
            value_origins.append(str(decoded.value_origin))
        if decoded.raw_value is None:
            return
        raw_values = metadata.setdefault("raw_values", [])
        if isinstance(raw_values, list):
            raw_values.append(decoded.raw_value)

    @classmethod
    def _apply_special_line(
        cls,
        state: FlextLdifUtilitiesParserRecord._RecordState,
        key_lower: str,
        remainder: str,
    ) -> bool:
        """Consume control/dn/changetype/moddn lines.

        Returns:
            Whether the line was consumed as a special record line.

        """
        if key_lower == "control":
            state.controls.append(
                (_parser.FlextLdifUtilitiesParserValues).build_control(
                    remainder.lstrip()
                ),
            )
            return True
        if key_lower == "dn":
            decoded_dn, origin, _ = _parser.FlextLdifUtilitiesParserValues.decode_value(
                remainder
            )
            state.dn = decoded_dn
            state.has_dn = True
            state.dn_was_base64 = origin is c.Ldif.ValueOrigin.BASE64
            return True
        if key_lower == "changetype":
            cls._handle_changetype_line(state, remainder)
            return True
        return cls._apply_moddn_field(
            state,
            key_lower,
            remainder,
        )

    @classmethod
    def _parse_data_line(
        cls,
        state: FlextLdifUtilitiesParserRecord._RecordState,
        line: str,
    ) -> None:
        """Consume one non-separator record line into the state.

        Raises:
            ValueError: When the line is malformed: no ``:`` separator, a
                second ``dn`` line, or an invalid value.

        """
        if ":" not in line:
            msg = f"Malformed LDIF line without ':' separator: {line!r}"
            raise ValueError(msg)
        key, _, remainder = line.partition(":")
        key = key.strip()
        if key.lower() == "dn" and state.has_dn:
            msg = (
                f"Second dn line {line!r} inside one record; records must be "
                "separated by a blank line"
            )
            raise ValueError(msg)
        if cls._apply_special_line(state, key.lower(), remainder):
            return
        decoded = cls._DecodedValue(
            *_parser.FlextLdifUtilitiesParserValues.decode_value(remainder)
        )
        attribute_name = key
        if state.changetype == c.Ldif.ChangeType.MODIFY:
            resolved_name = cls._apply_modify_field(state, key, decoded)
            if resolved_name is None:
                return
            attribute_name = resolved_name
        cls._store_attribute(state, attribute_name, decoded)

    @staticmethod
    def _build_entry(
        state: FlextLdifUtilitiesParserRecord._RecordState,
    ) -> p.Ldif.Entry:
        """Build the Entry model from accumulated record state.

        Returns:
            The resulting ``FlextLdifModels.Ldif.Entry``.

        """
        return flext_ldif.FlextLdifModels.Ldif.Entry(
            dn=flext_ldif.FlextLdifModels.Ldif.DN(value=state.dn.strip()),
            attributes=flext_ldif.FlextLdifModels.Ldif.Attributes.model_validate({
                "attributes": state.attrs,
                "attribute_metadata": state.attribute_metadata,
            }),
            record_kind=state.record_kind,
            controls=list(state.controls),
            change_operations=list(state.change_operations),
            changetype=state.changetype,
            newrdn=state.newrdn,
            deleteoldrdn=state.deleteoldrdn,
            newsuperior=state.newsuperior,
            raw_record_lines=list(state.raw_record_lines),
            metadata=_parser.FlextLdifUtilitiesParserMetadata.build_rfc_entry_metadata(
                state.dn.strip(),
                state.raw_record_lines,
                state.comments,
                dn_was_base64=state.dn_was_base64,
            ),
        )

    @staticmethod
    def parse_ldif_record(
        lines: MutableSequence[str],
    ) -> p.Result[p.Ldif.Entry]:
        """Parse a single unfolded LDIF record into Entry.

        Returns:
            The entry, or a failure; a failure caused by one line carries
            that line's 0-based index under ``c.Ldif.RECORD_LINE_INDEX`` in
            its ``error_data``.

        """
        state = FlextLdifUtilitiesParserRecord._RecordState()
        for index, line in enumerate(lines):
            if not line:
                continue
            if line.startswith("#"):
                state.comments.append(line)
                continue
            state.raw_record_lines.append(line)
            if line == "-":
                FlextLdifUtilitiesParserRecord.finalize_change_operation(
                    state.current_change_operation,
                    state.change_operations,
                )
                state.current_change_operation = None
                continue
            try:
                FlextLdifUtilitiesParserRecord._parse_data_line(state, line)
            except ValueError as exc:
                return flext_ldif.r[flext_ldif.FlextLdifModels.Ldif.Entry].fail(
                    str(exc),
                    error_data={c.Ldif.RECORD_LINE_INDEX: index},
                    exception=exc,
                )
        FlextLdifUtilitiesParserRecord.finalize_change_operation(
            state.current_change_operation,
            state.change_operations,
        )
        if not state.has_dn:
            return flext_ldif.r[flext_ldif.FlextLdifModels.Ldif.Entry].fail(
                "No DN found in entry"
            )
        try:
            entry = FlextLdifUtilitiesParserRecord._build_entry(state)
            return flext_ldif.r[flext_ldif.FlextLdifModels.Ldif.Entry].ok(entry)
        except ValueError as exc:
            return flext_ldif.r[flext_ldif.FlextLdifModels.Ldif.Entry].fail(
                f"Failed to create entry {state.dn}: {exc}", exception=exc
            )


__all__: list[str] = ["FlextLdifUtilitiesParserRecord"]
