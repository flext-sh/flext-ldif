"""Entries Service - direct typed entry operations.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import MutableMapping, MutableSequence
from typing import TYPE_CHECKING, Annotated, cast

import flext_ldif
from flext_ldif import m, p, s, t

if TYPE_CHECKING:
    from collections.abc import Sequence


class FlextLdifEntries(s[p.Ldif.Response]):
    """Entry operations with strict contracts."""

    entries: Annotated[
        MutableSequence[m.Ldif.Entry],
        m.Field(
            default_factory=list,
            exclude=True,
            description="Entries processed when the configured operation runner is "
            "used.",
        ),
    ]
    operation: Annotated[
        str | None,
        m.Field(
            default=None,
            exclude=True,
            description="Configured entry operation executed by "
            "run_configured_operation().",
        ),
    ]
    attributes_to_remove: Annotated[
        MutableSequence[str],
        m.Field(
            default_factory=list,
            exclude=True,
            description=(
                "Attributes removed by run_configured_operation() when using "
                "the configured remove-attributes operation."
            ),
        ),
    ]

    @staticmethod
    def _extract_dn_from_dict(entry: t.MutableAttributeMapping) -> p.Result[str]:
        dn_value = entry.get("dn")
        if dn_value is None:
            return flext_ldif.r[str].fail("Dict entry missing 'dn' key")
        if isinstance(dn_value, str):
            return flext_ldif.r[str].ok(dn_value)
        if isinstance(dn_value, list):
            return flext_ldif.r[str].ok(dn_value[0] if dn_value else "")
        return flext_ldif.r[str].fail("Dict entry has unsupported 'dn' value type")

    @staticmethod
    def _extract_dn_from_object(entry: t.JsonValue | p.Ldif.Entry) -> p.Result[str]:
        dn_value = getattr(entry, "dn", None)
        if dn_value is None:
            return flext_ldif.r[str].fail("Entry missing DN (dn is None)")
        if isinstance(dn_value, m.Ldif.DN):
            return flext_ldif.r[str].ok(str(dn_value))
        if isinstance(dn_value, str):
            return flext_ldif.r[str].ok(dn_value)
        if isinstance(dn_value, list):
            return flext_ldif.r[str].ok(cast("str", dn_value[0] if dn_value else ""))
        return flext_ldif.r[str].fail("Invalid DN value type")

    @staticmethod
    def _normalize_list_value(value: MutableSequence[str]) -> p.Result[str]:
        if not value:
            return flext_ldif.r[str].fail("Cannot normalize empty list")
        return FlextLdifEntries._normalize_string_value(value[0])

    @staticmethod
    def _normalize_string_value(value: str) -> p.Result[str]:
        stripped = value.strip()
        if not stripped:
            return flext_ldif.r[str].fail("Cannot normalize empty string")
        return flext_ldif.r[str].ok(stripped)

    @staticmethod
    def create_entry(
        dn: str,
        attributes: t.MutableAttributeMapping,
        objectclasses: MutableSequence[str] | None = None,
    ) -> p.Result[p.Ldif.Entry]:
        """Create a validated entry from DN and attributes.

        Returns:
            The resulting ``p.Result[p.Ldif.Entry]``.

        """
        if not flext_ldif.u.Ldif.validate_dn(dn):
            return flext_ldif.r[p.Ldif.Entry].fail(f"Invalid DN: {dn}")
        final_attrs = dict(attributes)
        if objectclasses:
            final_attrs[flext_ldif.c.Ldif.DictKeys.OBJECTCLASS] = objectclasses
        return m.Ldif.Entry.create(dn=dn, attributes=final_attrs)

    @staticmethod
    def normalize_attribute_values(
        attribute: t.Ldif.UnconvertedAttributeValue
        | Sequence[str]
        | set[str]
        | frozenset[str],
    ) -> p.Result[MutableSequence[str]]:
        """Normalize attribute input into a list of strings.

        Returns:
            The resulting ``p.Result[MutableSequence[str]]``.

        """
        match attribute:
            case str() as value:
                return flext_ldif.r[MutableSequence[str]].ok([value])
            case list() as values:
                return flext_ldif.r[MutableSequence[str]].ok(values)
            case tuple() | set() | frozenset() as values:
                return flext_ldif.r[MutableSequence[str]].ok(list(values))
            case _:
                return flext_ldif.r[MutableSequence[str]].fail(
                    "Unsupported attribute input type",
                )

    @staticmethod
    def resolve_entry_attributes(
        entry: p.Ldif.Entry,
    ) -> p.Result[t.MutableStrSequenceMapping]:
        """Get entry attributes mapping.

        Returns:
            The resulting ``p.Result[t.MutableStrSequenceMapping]``.

        """
        if entry.attributes is None:
            return flext_ldif.r[t.MutableStrSequenceMapping].fail(
                "Entry has no attributes"
            )
        attrs: t.MutableStrSequenceMapping = dict(entry.attributes.attributes)
        return flext_ldif.r[t.MutableStrSequenceMapping].ok(attrs)

    @staticmethod
    def resolve_entry_dn(
        entry: p.Ldif.Entry | t.MutableAttributeMapping,
    ) -> p.Result[str]:
        """Read DN from model or dictionary entry.

        Returns:
            The resulting ``p.Result[str]``.

        """
        if isinstance(entry, MutableMapping):
            return FlextLdifEntries._extract_dn_from_dict(entry)
        return FlextLdifEntries._extract_dn_from_object(entry)

    @staticmethod
    def resolve_entry_objectclasses(
        entry: p.Ldif.Entry,
    ) -> p.Result[MutableSequence[str]]:
        """Get objectClass values from entry attributes.

        Returns:
            The resulting ``p.Result[MutableSequence[str]]``.

        """
        attributes_result = FlextLdifEntries.resolve_entry_attributes(entry)
        if attributes_result.failure:
            return flext_ldif.r[MutableSequence[str]].fail(
                f"Failed to get entry attributes: {attributes_result.error}",
            )
        attributes: t.MutableStrSequenceMapping = {
            attr_name: list(attr_values)
            for attr_name, attr_values in attributes_result.value.items()
        }
        objectclass_key = flext_ldif.c.Ldif.DictKeys.OBJECTCLASS.lower()
        objectclasses = next(
            (
                list(attr_values)
                for attr_name, attr_values in attributes.items()
                if attr_name.lower() == objectclass_key
            ),
            None,
        )
        if objectclasses is not None:
            return flext_ldif.r[MutableSequence[str]].ok(objectclasses)
        return flext_ldif.r[MutableSequence[str]].fail(
            "Entry is missing objectClass attribute",
        )

    @staticmethod
    def remove_attributes(
        entry: p.Ldif.Entry,
        attributes_to_remove: MutableSequence[str],
    ) -> p.Result[p.Ldif.Entry]:
        """Remove selected attributes from a single entry.

        Returns:
            The resulting ``p.Result[p.Ldif.Entry]``.

        """
        if entry.attributes is None:
            return flext_ldif.r[p.Ldif.Entry].ok(entry)
        attrs_to_remove_lower = {attr.lower() for attr in attributes_to_remove}
        new_attrs: t.MutableAttributeMapping = {
            k: v
            for k, v in entry.attributes.attributes.items()
            if k.lower() not in attrs_to_remove_lower
        }
        dn_value = entry.dn.value if entry.dn is not None else entry.dn_str
        return m.Ldif.Entry.create(
            dn=dn_value,
            attributes=new_attrs,
            metadata=(
                m.Ldif.ServerMetadata.model_validate(entry.metadata)
                if entry.metadata is not None
                else None
            ),
        )

    def run_configured_operation(self) -> p.Result[MutableSequence[p.Ldif.Entry]]:
        """Run the configured entry operation against the bound entries.

        Returns:
            The resulting ``p.Result[MutableSequence[p.Ldif.Entry]]``.

        """
        if not self.operation:
            return flext_ldif.r[MutableSequence[p.Ldif.Entry]].fail(
                "No operation specified"
            )
        if self.operation == flext_ldif.c.Ldif.ENTRY_OPERATION_REMOVE_ATTRIBUTES:
            if not self.attributes_to_remove:
                return flext_ldif.r[MutableSequence[p.Ldif.Entry]].fail(
                    "No attributes_to_remove specified for remove-attributes operation",
                )
            results: MutableSequence[p.Ldif.Entry] = []
            for entry in self.entries:
                result = self.remove_attributes(entry, self.attributes_to_remove)
                if result.success:
                    results.append(result.value)
            return flext_ldif.r[MutableSequence[p.Ldif.Entry]].ok(results)
        return flext_ldif.r[MutableSequence[p.Ldif.Entry]].fail(
            f"Unknown operation: {self.operation}",
        )


__all__: list[str] = ["FlextLdifEntries"]
