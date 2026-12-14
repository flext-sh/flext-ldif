"""Dispatch utilities for FLEXT-LDIF — routes between parent classes.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, MutableSequence, Sequence
from typing import TYPE_CHECKING, overload

from flext_cli import u

import flext_ldif
from flext_ldif import FlextLdifModels, _utilities, p, t
from flext_ldif._utilities import FlextLdifUtilitiesPipeline

if TYPE_CHECKING:
    from typing import ClassVar, TypeGuard


class FlextLdifUtilitiesDispatch:
    """Override dispatchers that route between parent classes."""

    _ENTRY_LIST_ADAPTER: ClassVar[
        FlextLdifModels.TypeAdapter[list[FlextLdifModels.Ldif.Entry]]
    ] = u.type_adapter(list[FlextLdifModels.Ldif.Entry])
    _ACL_LIST_ADAPTER: ClassVar[
        FlextLdifModels.TypeAdapter[list[FlextLdifModels.Ldif.Acl]]
    ] = u.type_adapter(list[FlextLdifModels.Ldif.Acl])

    @staticmethod
    def as_entry(
        value: t.ModelInput[t.Ldif.EntryLike] | p.BaseModel,
    ) -> p.Ldif.Entry:
        """Coerce an entry-like value into the canonical LDIF entry model.

        Returns:
            The resulting ``p.Ldif.Entry``.

        """
        validated: p.Ldif.Entry = FlextLdifModels.Ldif.Entry.model_validate(value)
        return validated

    @staticmethod
    def as_entries(
        values: t.ModelInput[Sequence[t.Ldif.EntryLike]] | p.Ldif.ParseResponse,
    ) -> MutableSequence[p.Ldif.Entry]:
        """Coerce an entry sequence into canonical LDIF entry models.

        Returns:
            The resulting ``MutableSequence[p.Ldif.Entry]``.

        """
        if isinstance(
            values, (FlextLdifModels.Ldif.ParseResponse, p.Ldif.ParseResponse)
        ):
            entries_out: MutableSequence[p.Ldif.Entry] = []
            entries_out.extend(values.entries)
            return entries_out
        validated = FlextLdifUtilitiesDispatch._ENTRY_LIST_ADAPTER.validate_python(
            values
        )
        entries_list: MutableSequence[p.Ldif.Entry] = []
        entries_list.extend(validated)
        return entries_list

    @staticmethod
    def as_acl(value: t.ModelInput[t.Ldif.AclLike]) -> p.Ldif.Acl:
        """Coerce an ACL-like value into the canonical LDIF ACL model.

        Returns:
            The resulting ``p.Ldif.Acl``.

        """
        validated: p.Ldif.Acl = FlextLdifModels.Ldif.Acl.model_validate(value)
        return validated

    @staticmethod
    def as_acls(
        values: t.ModelInput[Sequence[t.Ldif.AclLike]],
    ) -> MutableSequence[p.Ldif.Acl]:
        """Coerce an ACL sequence into canonical LDIF ACL models.

        Returns:
            The resulting ``MutableSequence[p.Ldif.Acl]``.

        """
        validated = FlextLdifUtilitiesDispatch._ACL_LIST_ADAPTER.validate_python(values)
        acls_list: MutableSequence[p.Ldif.Acl] = []
        acls_list.extend(validated)
        return acls_list

    @staticmethod
    @overload
    def parse_definition(
        definition: str | p.Ldif.DN | None,
        server_type: str | None = None,
        parse_parts_hook: None = None,
    ) -> p.Result[t.MutableStrPairSequence]: ...

    @staticmethod
    @overload
    def parse_definition(
        definition: str | p.Ldif.DN | None,
        server_type: str | None,
        parse_parts_hook: Callable[[str], t.Ldif.MutableMetadataMapping]
        | Callable[[str], p.Result[t.Ldif.MutableMetadataMapping]],
    ) -> p.Result[t.Ldif.MutableMetadataMapping]: ...

    @staticmethod
    def parse_definition(  # ruff: ignore[too-many-branches] - schema definition parsing is inherently branch-heavy
        definition: str | p.Ldif.DN | None,
        server_type: str | None = None,
        parse_parts_hook: Callable[[str], t.Ldif.MutableMetadataMapping]
        | Callable[[str], p.Result[t.Ldif.MutableMetadataMapping]]
        | None = None,
    ) -> p.Result[t.MutableStrPairSequence] | p.Result[t.Ldif.MutableMetadataMapping]:

        result: (
            p.Result[t.MutableStrPairSequence] | p.Result[t.Ldif.MutableMetadataMapping]
        )
        if definition is None:
            result = flext_ldif.r[t.Ldif.MutableMetadataMapping].fail(
                "DN cannot be None"
            )
        elif isinstance(definition, FlextLdifModels.Ldif.DN):
            result = _utilities.FlextLdifUtilitiesDN.parse_dn(definition)
        elif parse_parts_hook is None:
            if server_type is None:
                result = _utilities.FlextLdifUtilitiesDN.parse_dn(definition)
            else:
                if isinstance(definition, FlextLdifModels.Ldif.DN):
                    attr_definition = definition.value
                elif isinstance(definition, str):
                    attr_definition = definition
                else:
                    attr_definition = ""
                result = (_utilities.FlextLdifUtilitiesSchema).parse_attribute(
                    attr_definition
                )

        else:
            if isinstance(definition, FlextLdifModels.Ldif.DN):
                hook_definition = definition.value
            elif isinstance(definition, str):
                hook_definition = definition
            else:
                hook_definition = ""
            parsed_value = parse_parts_hook(hook_definition)
            # Mapping is a native ABC check; the p.Result runtime protocol
            # check walks every protocol member per call.
            if isinstance(parsed_value, Mapping):
                converted: t.Ldif.MutableMetadataMapping = dict(parsed_value)
                result = flext_ldif.r[t.Ldif.MutableMetadataMapping].ok(converted)
            else:
                result = parsed_value
        return result

    @staticmethod
    def validate(
        value_or_entries: MutableSequence[p.Ldif.Entry] | t.JsonValue | str | p.Ldif.DN,
        *validators: p.ValidatorSpec,
        pipeline: FlextLdifUtilitiesPipeline.ValidationPipeline | None = None,
    ) -> (
        p.Result[MutableSequence[FlextLdifUtilitiesPipeline.ValidationResult]]
        | p.Result[t.JsonValue]
        | bool
    ):
        """Validate entries against rules.

        Returns:
            The resulting
                ``p.Result[MutableSequence[FlextLdifUtilitiesPipeline.ValidationResult]]
                | p.Result[t.JsonValue] | bool``.

        """
        match True:
            case _ if not validators and isinstance(
                value_or_entries,
                (str, FlextLdifModels.Ldif.DN),
            ):
                result: (
                    p.Result[
                        MutableSequence[FlextLdifUtilitiesPipeline.ValidationResult]
                    ]
                    | p.Result[t.JsonValue]
                    | bool
                ) = _utilities.FlextLdifUtilitiesDN.validate_dn(value_or_entries)
            case _ if not validators and FlextLdifUtilitiesDispatch._is_entry_sequence(
                value_or_entries,
            ):
                result = FlextLdifUtilitiesDispatch._validate_entries(
                    value_or_entries,
                    pipeline=pipeline,
                )
            case _ if isinstance(value_or_entries, Sequence) and not isinstance(
                value_or_entries,
                flext_ldif.c.STR_BYTES_TYPES,
            ):
                result = flext_ldif.r[t.JsonValue].fail(
                    "validator call requires scalar, not entry sequence",
                )
            case _ if isinstance(value_or_entries, FlextLdifModels.Ldif.DN):
                result = _utilities.FlextLdifUtilitiesValidation.validate_ldif_value(
                    value_or_entries.value,
                    *validators,
                )
            case _ if isinstance(value_or_entries, p.Ldif.DN):
                result = _utilities.FlextLdifUtilitiesValidation.validate_ldif_value(
                    value_or_entries.value,
                    *validators,
                )
            case _ if isinstance(value_or_entries, str):
                result = _utilities.FlextLdifUtilitiesValidation.validate_ldif_value(
                    value_or_entries,
                    *validators,
                )
            case _:
                result = flext_ldif.r[t.JsonValue].fail("unsupported validation value")
        return result

    @staticmethod
    def _validate_entries(
        entries: MutableSequence[p.Ldif.Entry],
        *,
        pipeline: FlextLdifUtilitiesPipeline.ValidationPipeline | None = None,
    ) -> p.Result[MutableSequence[FlextLdifUtilitiesPipeline.ValidationResult]]:
        """Validate LDIF entries.

        Returns:
            The resulting
                ``p.Result[MutableSequence[FlextLdifUtilitiesPipeline.ValidationResult]]``.

        """
        validation_pipeline = (
            pipeline or FlextLdifUtilitiesPipeline.ValidationPipeline()
        )
        return validation_pipeline.validate(entries)

    @staticmethod
    def _is_entry_sequence(
        obj: MutableSequence[p.Ldif.Entry] | t.JsonValue | str | p.Ldif.DN,
    ) -> TypeGuard[MutableSequence[p.Ldif.Entry]]:
        """Check if value is a Sequence of Entry objects (dispatch helper).

        Returns:
            The resulting
                ``TypeGuard[MutableSequence[FlextLdifModels.Ldif.Entry]]``.

        """
        if isinstance(obj, (str, bytes, FlextLdifModels.Ldif.DN)):
            return False
        if not isinstance(obj, Sequence):
            return False
        FlextLdifUtilitiesDispatch._ENTRY_LIST_ADAPTER.validate_python(obj)
        return True


__all__: list[str] = ["FlextLdifUtilitiesDispatch"]
