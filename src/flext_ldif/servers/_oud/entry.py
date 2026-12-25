"""Oracle Unified Directory (OUD) Servers.

Provides OUD-specific servers for schema, ACL, and entry processing.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import Mapping, MutableSequence
from typing import TYPE_CHECKING, override

import flext_ldif
from flext_ldif import p, t
from flext_ldif.servers import _oud
from flext_ldif.servers._oud import FlextLdifServersOudEntryParse
from flext_ldif.servers._rfc import FlextLdifServersRfcEntry

if TYPE_CHECKING:
    from collections.abc import Sequence


class FlextLdifServersOudEntry(
    FlextLdifServersOudEntryParse,
    FlextLdifServersRfcEntry,
):
    """Oracle OUD Entry implementation extending RFC 2849.

    OUD-specific overrides: ``can_handle`` (DN/attribute pattern detection),
    ``parse_server`` / ``parse_entry`` / ``_hook_post_parse_entry``
    (OUD post-processing), ``_hook_pre_write_entry`` / ``_write_entry``
    (schema definition normalization + phase-aware ACL handling + comment
    generation). Stateless helpers come from
    ``FlextLdifServersOudHelpers`` (composed Mixin facade); the parse
    loop and ACL finalize hook come from
    ``FlextLdifServersOudEntryParse``.
    """

    @override
    def can_handle(
        self,
        entry_dn: str,
        attributes: t.MutableStrSequenceMapping,
    ) -> bool:
        """Match OUD-specific DN/attribute patterns or fall back on objectclass.

        Returns:
            The resulting ``bool``.

        """
        oud_constants = _oud.FlextLdifServersOudConstants
        patterns_config = flext_ldif.m.Ldif.ServerPatternsConfig(
            dn_patterns=oud_constants.DN_DETECTION_PATTERNS,
            attr_prefixes=oud_constants.DETECTION_ATTRIBUTE_PREFIXES,
            attr_names=oud_constants.BOOLEAN_ATTRIBUTES,
            keyword_patterns=oud_constants.KEYWORD_PATTERNS,
        )
        return (
            flext_ldif.u.Ldif.matches_entry_server_patterns(
                entry_dn, attributes, patterns_config
            )
            or "objectclass" in attributes
        )

    @override
    def parse_entry(
        self,
        entry_dn: str,
        entry_attrs: t.MutableStrSequenceMapping | p.Ldif.Entry,
    ) -> p.Result[p.Ldif.Entry]:
        """Delegate RFC parse, then enrich entry metadata with OUD round-trip context.

        Returns:
            The resulting ``p.Result[p.Ldif.Entry]``.

        """
        entry_attrs_dict: t.MutableStrSequenceMapping = {}
        if isinstance(entry_attrs, Mapping):
            for key, values in entry_attrs.items():
                entry_attrs_dict[key] = list(values)
        elif entry_attrs.attributes and entry_attrs.attributes.attributes:
            entry_attrs_dict = {
                k: list(vs) for k, vs in entry_attrs.attributes.attributes.items()
            }
        result = super().parse_entry(entry_dn, entry_attrs_dict)
        if result.failure:
            return result
        entry = result.value
        original_attribute_case: t.MutableStrMapping = {}
        for attr_name in entry_attrs_dict:
            original_attribute_case[attr_name.lower()] = attr_name
        metadata_config = flext_ldif.m.Ldif.EntryParseMetadataConfig.model_validate({
            "server_type": flext_ldif.c.Ldif.ServerTypes.OUD,
            "original_entry_dn": entry_dn,
            "cleaned_dn": str(entry.dn) if entry.dn else entry_dn,
            "original_dn_line": f"dn: {entry_dn}",
            "original_attr_lines": [],
            "dn_was_base64": False,
            "original_attribute_case": original_attribute_case,
        })
        metadata = flext_ldif.u.Ldif.build_entry_parse_metadata(metadata_config)
        entry = entry.model_copy(update={"metadata": metadata})
        return flext_ldif.r[p.Ldif.Entry].ok(entry)

    @override
    def _hook_post_parse_entry(self, entry: p.Ldif.Entry) -> p.Result[p.Ldif.Entry]:
        """Validate OUD ACI macros and merge ACL metadata into the parsed entry.

        Returns:
            The resulting ``p.Result[p.Ldif.Entry]``.

        """
        attrs_dict: t.MutableStrSequenceMapping = (
            entry.attributes.attributes if entry.attributes is not None else {}
        )
        aci_attrs = attrs_dict.get("aci")
        if not (aci_attrs and flext_ldif.u.matches_type(aci_attrs, (list, tuple))):
            return flext_ldif.r[p.Ldif.Entry].ok(entry)
        process_result = FlextLdifServersOudEntry._process_aci_attribute_values(
            aci_attrs,
        )
        if process_result.failure:
            return flext_ldif.r[p.Ldif.Entry].from_failure(process_result)
        has_macros, acl_metadata_extensions = process_result.value
        if has_macros:
            FlextLdifServersOudEntry._log_aci_macros_preserved(entry, aci_attrs)
        return flext_ldif.r[p.Ldif.Entry].ok(
            _oud.FlextLdifServersOudHelpers.merge_acl_metadata_to_entry(
                entry,
                acl_metadata_extensions,
            ),
        )

    @staticmethod
    def _process_aci_attribute_values(
        aci_attrs: Sequence[str],
    ) -> p.Result[tuple[bool, t.Ldif.MutableMetadataInputMapping]]:
        """Process each ACI value, accumulating metadata and the macro flag.

        Returns:
            The resulting ``p.Result[tuple[bool,
                t.Ldif.MutableMetadataInputMapping]]``.

        """
        has_macros = False
        acl_metadata_extensions: t.Ldif.MutableMetadataInputMapping = {}
        for aci_value in aci_attrs:
            if not flext_ldif.u.matches_type(aci_value, str):
                continue
            process_result = _oud.FlextLdifServersOudHelpers.process_single_aci_value(
                aci_value,
                acl_metadata_extensions,
            )
            if process_result.failure:
                return flext_ldif.r[
                    tuple[bool, t.Ldif.MutableMetadataInputMapping]
                ].from_failure(
                    process_result,
                )
            if process_result.value:
                has_macros = True
        return flext_ldif.r[tuple[bool, t.Ldif.MutableMetadataInputMapping]].ok((
            has_macros,
            acl_metadata_extensions,
        ))

    @staticmethod
    def _log_aci_macros_preserved(
        entry: p.Ldif.Entry,
        aci_attrs: Sequence[str],
    ) -> None:
        """Log that an entry carries OUD ACI macros preserved for runtime expansion."""
        aci_list = (
            list(aci_attrs)
            if flext_ldif.u.matches_type(aci_attrs, (list, tuple))
            else [str(aci_attrs)]
        )
        flext_ldif.u.fetch_logger(__name__).debug(
            "Entry contains OUD ACI macros - preserved for runtime expansion",
            entry_dn=str(entry.dn) if entry.dn else "",
            aci_count=len(aci_list),
        )

    @override
    def _hook_pre_write_entry(self, entry: p.Ldif.Entry) -> p.Result[p.Ldif.Entry]:
        """Normalize schema definitions for OUD (RFC 4512 SYNTAX OIDs) before write.

        Returns:
            The resulting ``p.Result[p.Ldif.Entry]``.

        """
        if not _oud.FlextLdifServersOudHelpers.carries_schema_definitions(entry):
            return flext_ldif.r[p.Ldif.Entry].ok(entry)
        if not isinstance(self.parent_server, p.Ldif.RegistryBound):
            return flext_ldif.r[p.Ldif.Entry].fail_op(
                "normalize OUD schema definitions",
                "Explicit registry-bound parent is required",
            )
        return _oud.FlextLdifServersOudHelpers.normalize_schema_definitions_for_write(
            entry,
            registry=self.parent_server.registry,
        )

    @override
    def _write_entry(self, entry_data: p.Ldif.Entry) -> p.Result[str]:
        """Write entry with OUD pre-write hook + phase-aware ACL handling + DN.

        # normalization.

        Returns:
            The resulting ``p.Result[str]``.

        """
        hook_result = self._hook_pre_write_entry(entry_data)
        if hook_result.failure:
            return flext_ldif.r[str].from_failure(hook_result)
        normalized_entry = hook_result.value
        entry_to_write = _oud.FlextLdifServersOudHelpers.restore_entry_from_metadata(
            normalized_entry,
        )
        write_options = self._extract_write_format_options(entry_to_write.metadata)
        ldif_parts: MutableSequence[str] = []
        ldif_parts.extend(
            _oud.FlextLdifServersOudHelpers.add_original_entry_comments(
                entry_data,
                write_options,
            ),
        )
        entry_data = normalized_entry
        if (
            write_options is not None
            and write_options.comment_acl_in_non_acl_phases
            and write_options.entry_category is not None
            and write_options.entry_category != flext_ldif.c.Ldif.Categories.ACL
            and write_options.acl_attribute_names
        ):
            entry_data = _oud.FlextLdifServersOudHelpers.comment_acl_attributes(
                entry_data,
                write_options.acl_attribute_names,
            )
            _oud.FlextLdifServersOudHelpers.add_oud_acl_comments(
                ldif_parts,
                entry_data,
                write_options,
            )
        if _oud.FlextLdifServersOudConstants.ACL_NORMALIZE_DNS_IN_VALUES:
            entry_data = _oud.FlextLdifServersOudHelpers.normalize_acl_dns(entry_data)
        return (
            super()
            ._write_entry(entry_data)
            .map(
                lambda ldif_text: flext_ldif.u.Ldif.finalize_ldif_text([
                    *ldif_parts,
                    ldif_text,
                ])
            )
        )


__all__: list[str] = ["FlextLdifServersOudEntry"]
