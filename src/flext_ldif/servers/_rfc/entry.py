"""RFC 2849 compliant LDIF entry parser and writer for flext-ldif.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import MutableSequence
from typing import override

import flext_ldif
from flext_ldif import p, t
from flext_ldif.servers._base import FlextLdifServersBaseEntry


class FlextLdifServersRfcEntry(
    FlextLdifServersBaseEntry,
):
    """RFC 2849 compliant LDIF entry processing."""

    __doc_inline__ = True

    @override
    def can_handle_attribute(self, attribute: p.Ldif.SchemaAttribute) -> bool:
        """Check if this server can handle a schema attribute.

        Returns:
            The resulting ``bool``.

        """
        del attribute
        return False

    @override
    def can_handle_objectclass(self, objectclass: p.Ldif.SchemaObjectClass) -> bool:
        """Check if this server can handle a schema objectClass.

        Returns:
            The resulting ``bool``.

        """
        del objectclass
        return False

    @override
    def _hook_post_parse_entry(self, entry: p.Ldif.Entry) -> p.Result[p.Ldif.Entry]:
        """Run hook after parsing an entry.

        Returns:
            The resulting ``p.Result[p.Ldif.Entry]``.

        """
        return flext_ldif.r[p.Ldif.Entry].ok(entry)

    @override
    def _hook_pre_write_entry(self, entry: p.Ldif.Entry) -> p.Result[p.Ldif.Entry]:
        """Run hook before writing an entry.

        Returns:
            The resulting ``p.Result[p.Ldif.Entry]``.

        """
        return flext_ldif.r[p.Ldif.Entry].ok(entry)

    @override
    def _normalize_attribute_name(self, attr_name: str) -> str:
        """Normalize attribute name to RFC 2849 canonical form.

        Returns:
            The resulting ``str``.

        """
        if not attr_name:
            return attr_name
        if attr_name.lower() == "objectclass":
            return "objectClass"
        return attr_name

    @override
    def _parse_entry_from_lines(
        self,
        lines: MutableSequence[str],
    ) -> p.Result[p.Ldif.Entry]:
        """Parse one unfolded LDIF record using the shared RFC utility.

        Returns:
            The resulting ``p.Result[p.Ldif.Entry]``.

        """
        parsed: p.Result[p.Ldif.Entry] = flext_ldif.u.Ldif.parse_ldif_record(lines)
        return parsed

    @override
    def can_handle(
        self,
        entry_dn: str,
        attributes: t.MutableStrSequenceMapping,
    ) -> bool:
        """Check if this RFC server can handle the entry.

        Returns:
            The resulting ``bool``.

        """
        if not entry_dn or not entry_dn.strip():
            return False
        attr_lower = {k.lower(): v for k, v in attributes.items()}
        return "objectclass" in attr_lower or "changetype" in attr_lower

    @override
    def _parse_content(
        self,
        ldif_content: str,
    ) -> p.Result[MutableSequence[p.Ldif.Entry]]:
        """Parse raw LDIF content string into Entry models.

        Returns:
            The resulting ``p.Result[MutableSequence[p.Ldif.Entry]]``.

        """
        if not ldif_content or not ldif_content.strip():
            return flext_ldif.r[MutableSequence[p.Ldif.Entry]].ok([])
        try:
            return self._parse_ldif_records(ldif_content)
        except ValueError as exc:
            flext_ldif.u.fetch_logger(__name__).exception(
                "Failed to parse LDIF content",
            )
            return flext_ldif.r[MutableSequence[p.Ldif.Entry]].fail_op(
                "Processing", exc
            )

    def _parse_ldif_records(
        self,
        ldif_content: str,
    ) -> p.Result[MutableSequence[p.Ldif.Entry]]:
        """Parse all LDIF records from non-empty content.

        Every record is read. When any record cannot become an entry the
        whole parse fails with a balance line (records read = entries +
        rejected) and, for each rejected record, the physical line number of
        the offending line (or of the record's first line when no single line
        is at fault), the record's DN line and the cause. The same rejections
        are carried as text under ``c.Ldif.REJECTED_RECORDS`` in ``error_data``.

        Returns:
            The resulting ``p.Result[MutableSequence[p.Ldif.Entry]]``.

        """
        records = flext_ldif.u.Ldif.split_numbered_records(ldif_content)
        entries: MutableSequence[p.Ldif.Entry] = []
        rejected: MutableSequence[str] = []
        failures: MutableSequence[p.Result[p.Ldif.Entry]] = []
        for record in records:
            result = self._parse_entry_from_lines([line for _, line in record])
            if result.success:
                entries.append(result.value)
                continue
            failures.append(result)
            line_index = (result.error_data or {}).get(
                flext_ldif.c.Ldif.RECORD_LINE_INDEX
            )
            offending = line_index if isinstance(line_index, int) else 0
            dn_line = next(
                (
                    text
                    for _, text in record
                    if text.partition(":")[0].strip().lower() == "dn"
                ),
                "no dn line",
            )
            rejected.append(
                f"LDIF line {record[offending][0]} | {dn_line} | {result.error}",
            )
        if not rejected:
            return flext_ldif.r[MutableSequence[p.Ldif.Entry]].ok(entries)
        balance = (
            f"LDIF parse rejected {len(rejected)} of {len(records)} records "
            f"({len(entries)} entries parsed)"
        )
        failure = flext_ldif.r[p.Ldif.Entry].accumulate_errors(*failures)
        error_data: t.JsonDict = (
            dict(failure.error_data) if failure.error_data is not None else {}
        )
        error_data[flext_ldif.c.Ldif.REJECTED_RECORDS] = list(rejected)
        return flext_ldif.r[MutableSequence[p.Ldif.Entry]].fail(
            "\n".join([balance, *rejected]),
            error_code=failure.error_code,
            error_data=error_data,
            exception=failure.exception,
        )


__all__: list[str] = ["FlextLdifServersRfcEntry"]
