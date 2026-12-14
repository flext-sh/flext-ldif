"""ACL preservation concern — keep original ACL permissions + metadata.

Holds ``_preserve_acl_metadata`` (permission remap by server pair + extension
merge) and ``_get_extensions_dict``, the preservation half of ACL conversion;
``FlextLdifConversionAcl`` inherits it. Self-contained (only ``self.logger``).

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import flext_ldif
from flext_ldif import c, p, s, t, u


class FlextLdifConversionAclPreserve(s[p.Ldif.Response]):
    """ACL permission + metadata preservation helpers."""

    @staticmethod
    def _get_extensions_dict(
        acl: p.Ldif.Acl,
    ) -> t.Ldif.MutableMetadataInputMapping:
        """Extract extensions dict from ACL metadata.

        Returns:
            The resulting ``t.Ldif.MutableMetadataInputMapping``.

        """

        def to_general_value(value: t.JsonPayload | None) -> t.JsonValue:
            normalized_local: t.JsonValue = u.normalize_to_json_value(
                value if value is not None else "",
            )
            return normalized_local

        metadata = acl.metadata
        if metadata is None or not metadata:
            return {}
        # mro-wgwh.5 (agent: kimi-coder) — extensions is a plain mapping now.
        return {
            key: to_general_value(value) for key, value in metadata.extensions.items()
        }

    def _apply_permission_mapping(
        self,
        original_acl: p.Ldif.Acl,
        converted_acl: p.Ldif.Acl,
        *,
        source_server_type: c.Ldif.ServerTypes | None,
        target_server_type: c.Ldif.ServerTypes | None,
    ) -> p.Ldif.Acl:
        """Map original permissions onto the converted ACL.

        Returns:
            The resulting ``m.Ldif.Acl``.

        """
        original_permissions = original_acl.permissions
        orig_perms_dict: t.MutableBoolMapping = (
            {
                key: bool(value)
                for key, value in original_permissions.model_dump(
                    exclude_defaults=True,
                    exclude_unset=True,
                ).items()
            }
            if original_permissions
            else {}
        )
        converted_permissions = converted_acl.permissions
        converted_has_permissions = converted_permissions is not None and any((
            converted_permissions.read,
            converted_permissions.write,
            converted_permissions.add,
            converted_permissions.delete,
            converted_permissions.search,
            converted_permissions.compare,
            converted_permissions.self_write,
            converted_permissions.proxy,
            converted_permissions.browse,
            converted_permissions.auth,
            converted_permissions.all,
        ))
        permission_settings = flext_ldif.m.Ldif.PermissionMappingConfig.model_validate({
            "original_acl": original_acl,
            "converted_acl": converted_acl,
            "orig_perms_dict": orig_perms_dict,
            "source_server_type": source_server_type,
            "target_server_type": target_server_type,
            "converted_has_permissions": converted_has_permissions,
        })
        server_pair = (
            (
                permission_settings.source_server_type,
                permission_settings.target_server_type,
            )
            if permission_settings.source_server_type is not None
            and permission_settings.target_server_type is not None
            else None
        )
        permission_mapping = {
            None: None,
            (c.Ldif.ServerTypes.OID, c.Ldif.ServerTypes.OUD): (
                "oid_to_oud",
                u.Ldif.map_oid_to_oud_permissions,
            ),
            (c.Ldif.ServerTypes.OUD, c.Ldif.ServerTypes.OID): (
                "oud_to_oid",
                u.Ldif.map_oud_to_oid_permissions,
            ),
        }.get(server_pair)
        mapping_type = "none"
        replacement_permissions: p.Ldif.AclPermissions | None = None
        match permission_mapping:
            case (mapping_type, permission_mapper):
                mapped_perms = permission_mapper(permission_settings.orig_perms_dict)
                normalized_perms = u.Ldif.build_mapped_permissions_dict(
                    mapped_perms,
                    {
                        key: u.Ldif.normalize_permission_key(key)
                        for key in c.Ldif.ACL_PERMISSION_KEYS
                    },
                )
                clean_permissions: t.MutableBoolMapping = {
                    key: value
                    for key, value in normalized_perms.items()
                    if value is not None
                }
                replacement_permissions = (
                    flext_ldif.m.Ldif.AclPermissions.model_validate(
                        clean_permissions,
                    )
                )
            case None if (
                not converted_has_permissions and original_permissions is not None
            ):
                mapping_type = "preserve_original"
                replacement_permissions = original_permissions.model_copy(deep=True)
            case None:
                replacement_permissions = None
        resolved_permissions = (
            permission_settings.converted_acl.permissions
            if replacement_permissions is None
            else replacement_permissions
        )
        updated_acl: p.Ldif.Acl = permission_settings.converted_acl.model_copy(
            update={"permissions": resolved_permissions},
            deep=True,
        )
        self.logger.debug(
            "ACL Mapping decision",
            mapping_type=mapping_type,
            normalized_source=str(permission_settings.source_server_type),
            normalized_target=str(permission_settings.target_server_type),
        )
        return updated_acl

    def _preserve_acl_metadata(
        self,
        original_acl: p.Ldif.Acl,
        converted_acl: p.Ldif.Acl,
        source_server_type: c.Ldif.ServerTypes | None = None,
        target_server_type: c.Ldif.ServerTypes | None = None,
    ) -> p.Ldif.Acl:
        """Preserve permissions and metadata from original ACL.

        Returns:
            The resulting ``m.Ldif.Acl``.

        """
        original_permissions = original_acl.permissions
        orig_perms_dict: t.MutableBoolMapping = (
            {
                key: bool(value)
                for key, value in original_permissions.model_dump(
                    exclude_defaults=True,
                    exclude_unset=True,
                ).items()
            }
            if original_permissions
            else {}
        )
        if orig_perms_dict:
            self.logger.debug(
                "ACL permission preservation",
                source_server_type=source_server_type or "",
                target_server_type=target_server_type or "",
                original_permissions=str(orig_perms_dict),
            )
            converted_acl = self._apply_permission_mapping(
                original_acl,
                converted_acl,
                source_server_type=source_server_type,
                target_server_type=target_server_type,
            )
        acl_step1 = (
            converted_acl.model_copy(
                update={"metadata": original_acl.metadata.model_copy(deep=True)},
                deep=True,
            )
            if original_acl.metadata and not converted_acl.metadata
            else converted_acl
        )
        original_extensions = self._get_extensions_dict(original_acl)
        if acl_step1.metadata is None:
            return acl_step1
        merged_ext_raw = {**original_extensions, **self._get_extensions_dict(acl_step1)}
        updated_metadata = acl_step1.metadata.model_copy(
            update={"extensions": merged_ext_raw},
            deep=True,
        )
        preserved_acl: p.Ldif.Acl = acl_step1.model_copy(
            update={"metadata": updated_metadata},
            deep=True,
        )
        return preserved_acl


__all__: list[str] = ["FlextLdifConversionAclPreserve"]
