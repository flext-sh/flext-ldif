"""OUD entry — Acl comment collectors.

Per AGENTS.md §2.3 (MRO Composition) + §3.1 (200-LOC cap): one of the
domain-specific Mixins composed into ``FlextLdifServersOudComments``.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_ldif import c, m
from flext_ldif.servers._oud import (
    FlextLdifConstantsServersOud,
    FlextLdifServersOudAclMetadata,
)

if TYPE_CHECKING:
    from collections.abc import MutableSequence, Sequence

    from flext_ldif import p, t


class FlextLdifServersOudCommentsAcl:
    """OUD Acl comment collection helpers (phases 01-03 comment sources)."""

    @staticmethod
    def _add_acl_value_comments(
        comments: MutableSequence[str],
        original_attr: str | None,
        attr_name: str,
        acl_values: Sequence[str],
    ) -> None:
        """Add TRANSFORMED and SKIP_TO_04 comments for ACL values.

        The TRANSFORMED line exists only when the entry records the original ACL
        attribute; a plain parsed entry comments its own attribute names.
        """
        for value in acl_values:
            if original_attr is not None:
                comments.extend(
                    f"# {line}"
                    for line in f"[TRANSFORMED] {original_attr}: {value}".splitlines()
                )
            comments.extend(
                f"# {line}"
                for line in f"[SKIP_TO_04] {attr_name}: {value}".splitlines()
            )

    @staticmethod
    def _collect_acl_from_extensions(
        entry: p.Ldif.Entry,
        acl_comments_dict: t.MutableStrSequenceMapping,
        acl_attr_names_to_skip: set[str],
    ) -> None:
        """Collect ACL comments from extensions.commented_attribute_values."""
        if not entry.metadata or not entry.metadata.extensions:
            return
        commented_acl_values_raw = entry.metadata.extensions.get(
            c.Ldif.COMMENTED_ATTRIBUTE_VALUES,
        )
        if commented_acl_values_raw is None:
            return
        commented_acl_values = (
            m.Ldif.CommentedAttributeValues.model_validate_json(
                commented_acl_values_raw,
            ).root
            if isinstance(commented_acl_values_raw, str)
            else m.Ldif.CommentedAttributeValues.model_validate(
                commented_acl_values_raw,
            ).root
        )
        if not commented_acl_values:
            return
        original_acl_attr = (FlextLdifServersOudAclMetadata).resolve_original_acl_attr(
            entry,
        )
        for acl_attr_name, acl_values_raw in commented_acl_values.items():
            if acl_attr_name.lower() in acl_attr_names_to_skip:
                continue
            acl_attr_names_to_skip.add(acl_attr_name.lower())
            converted = FlextLdifConstantsServersOud.ACL_ATTRIBUTE_NAME
            original = (
                original_acl_attr
                if acl_attr_name.lower() == converted and original_acl_attr is not None
                else acl_attr_name
            )
            if original not in acl_comments_dict:
                acl_comments_dict[original] = []
            FlextLdifServersOudCommentsAcl._add_acl_value_comments(
                acl_comments_dict[original],
                original,
                acl_attr_name,
                acl_values_raw,
            )

    @staticmethod
    def _collect_acl_from_transformations(
        entry: p.Ldif.Entry,
        acl_comments_dict: t.MutableStrSequenceMapping,
        acl_attr_names_to_skip: set[str],
    ) -> None:
        """Collect ACL comments from attribute_transformations with SKIP_TO_04."""
        if not entry.metadata or not entry.metadata.attribute_transformations:
            return
        for (
            attr_name,
            transformation,
        ) in entry.metadata.attribute_transformations.items():
            is_skip_to_04 = (
                transformation.reason and "SKIP_TO_04" in transformation.reason.upper()
            )
            if is_skip_to_04 and attr_name.lower() in c.Ldif.ACL_ATTR_NAMES:
                acl_attr_names_to_skip.add(attr_name.lower())
                if attr_name not in acl_comments_dict:
                    acl_comments_dict[attr_name] = []
                for acl_value in transformation.original_values:
                    acl_comments_dict[attr_name].extend([
                        f"# [REMOVED] {attr_name}: {acl_value}",
                        f"# [SKIP_TO_04] {attr_name}: {acl_value}",
                    ])


__all__: list[str] = ["FlextLdifServersOudCommentsAcl"]
