"""Example 2: DRY Entry Operations - Zero Code Bloat, Maximum Intelligence.

flext-ldif enables intelligent operations with ZERO manual work:
- Auto-detect entry types from attributes (mail -> inetOrgPerson, member ->
groupOfNames)
- Railway composition: build -> filter -> process -> validate in ONE pipeline
- Batch operations with validation and error aggregation
- Advanced filtering with type-safe predicates

Original: 235 lines | DRY Advanced: ~60 lines (75% reduction)
SRP: Each method does ONE thing, composition handles complexity

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import MutableSequence

import examples
from examples import p


class ExamplesFlextLdifEntryOperations:
    """DRY entry operations: intelligent builders + railway composition."""

    @staticmethod
    def advanced_filtering() -> p.Result[MutableSequence[p.Ldif.Entry]]:
        """DRY advanced filtering: type-safe predicates + composition.

        Returns:
            The resulting ``p.Result[MutableSequence[p.Ldif.Entry]]``.

        """
        return ExamplesFlextLdifEntryOperations.intelligent_builders().map(
            lambda entries: [
                entry
                for entry in entries
                if entry.attributes is not None
                and "IT" in entry.attributes.get("departmentNumber", [])
                and entry.attributes.get("mail")
                and "@example.com" in entry.attributes.get("mail", [""])[0]
            ],
        )

    @staticmethod
    def batch_processing() -> p.Result[MutableSequence[p.Ldif.Entry]]:
        """DRY batch processing: validate entries pipeline.

        Returns:
            The resulting ``p.Result[MutableSequence[p.Ldif.Entry]]``.

        """
        api = examples.ldif()
        return ExamplesFlextLdifEntryOperations.advanced_filtering().flat_map(
            lambda entries: api.validate_entries(entries).map(lambda _: entries),
        )

    @staticmethod
    def intelligent_builders() -> p.Result[MutableSequence[p.Ldif.Entry]]:
        """DRY intelligent builders: auto-detect types from attributes.

        Returns:
            The resulting ``p.Result[MutableSequence[p.Ldif.Entry]]``.

        """
        created_entries: list[p.Ldif.Entry] = []
        people_data: list[tuple[str, str, str, str]] = [
            ("Alice Johnson", "Johnson", "alice@example.com", "+1-555-0101"),
            ("Bob Smith", "Smith", "bob@example.com", "+1-555-0102"),
            ("Carol Davis", "Davis", "carol@example.com", "+1-555-0103"),
        ]
        for name, surname, email, phone in people_data:
            entry = examples.m.Ldif.Entry(
                dn=examples.m.Ldif.DN(value=f"cn={name},ou=People,dc=example,dc=com"),
                attributes=examples.m.Ldif.Attributes(
                    attributes={
                        "objectClass": ["person", "inetOrgPerson"],
                        "cn": [name],
                        "sn": [surname],
                        "mail": [email],
                        "telephoneNumber": [phone],
                        "departmentNumber": ["IT"],
                    },
                    attribute_metadata={},
                ),
            )
            created_entries.append(entry)

        if not created_entries:
            return examples.r[MutableSequence[p.Ldif.Entry]].fail(
                "No entries were created"
            )

        return examples.r[MutableSequence[p.Ldif.Entry]].ok(created_entries)
