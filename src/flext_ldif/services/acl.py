"""ACL Service - Direct ACL Processing with flext-core APIs.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import MutableMapping, MutableSequence
from typing import TYPE_CHECKING

import flext_ldif
from flext_ldif import p, t
from flext_ldif.services import FlextLdifServer

if TYPE_CHECKING:
    from collections.abc import Sequence


class FlextLdifAcl(FlextLdifServer):
    """Direct ACL processing service using flext-core APIs."""

    @staticmethod
    def _is_schema_entry(entry: p.Ldif.Entry) -> bool:
        """Check if entry is a schema entry.

        Returns:
            The resulting ``bool``.

        """
        is_schema: bool = flext_ldif.u.Ldif.detects_schema_entry(entry, strict=False)
        return is_schema

    @staticmethod
    def evaluate_acl_context(
        acls: Sequence[t.Ldif.AclLike],
        required_permissions: p.Ldif.AclPermissions | t.MutableBoolMapping,
    ) -> p.Result[p.Ldif.AclEvaluationResult]:
        """Evaluate if ACLs grant required permissions.

        Returns:
            The resulting ``p.Result[p.Ldif.AclEvaluationResult]``.

        """
        required: p.Ldif.AclPermissions
        if isinstance(required_permissions, MutableMapping):
            mapping: t.MutableBoolMapping = required_permissions
            perms_dict: t.MutableBoolMapping = dict(mapping.items())
            required = flext_ldif.m.Ldif.AclPermissions.model_validate(
                flext_ldif.m.Ldif.AclPermissions.filter_rfc_compliant_permissions(
                    perms_dict
                ),
            )
        else:
            required = required_permissions
        permission_keys = (
            flext_ldif.c.Ldif.RfcAclPermission.READ.value,
            flext_ldif.c.Ldif.RfcAclPermission.WRITE.value,
            flext_ldif.c.Ldif.RfcAclPermission.DELETE.value,
            flext_ldif.c.Ldif.RfcAclPermission.ADD.value,
            flext_ldif.c.Ldif.RfcAclPermission.SEARCH.value,
            flext_ldif.c.Ldif.RfcAclPermission.COMPARE.value,
        )
        required_perms = [
            permission
            for permission in permission_keys
            if getattr(required, permission)
        ]
        evaluation: p.Ldif.AclEvaluationResult = flext_ldif.m.Ldif.AclEvaluationResult(
            granted=False,
            matched_acl=None,
            message="No ACLs to evaluate - access denied by default",
            statistics=flext_ldif.m.Ldif.Statistics(),
        )
        if not acls:
            pass
        elif not required_perms:
            evaluation = flext_ldif.m.Ldif.AclEvaluationResult(
                granted=True,
                matched_acl=flext_ldif.u.Ldif.as_acl(acls[0]),
                message="No permissions required - access granted trivially",
                statistics=flext_ldif.m.Ldif.Statistics(),
            )
        else:
            found_result = flext_ldif.u.find(
                acls,
                predicate=lambda acl: (
                    (permissions := acl.permissions) is not None
                    and all(getattr(permissions, perm) for perm in required_perms)
                ),
            )
            if found_result.success:
                found_acl = found_result.value
                evaluation = flext_ldif.m.Ldif.AclEvaluationResult(
                    granted=True,
                    matched_acl=flext_ldif.u.Ldif.as_acl(found_acl),
                    message=f"ACL '{found_acl.name}' "
                    f"grants required permissions: {required_perms}",
                    statistics=flext_ldif.m.Ldif.Statistics(),
                )
            else:
                evaluation = flext_ldif.m.Ldif.AclEvaluationResult(
                    granted=False,
                    matched_acl=None,
                    message=f"No ACL grants required permissions: {required_perms}",
                    statistics=flext_ldif.m.Ldif.Statistics(),
                )
        return flext_ldif.r[p.Ldif.AclEvaluationResult].ok(evaluation)

    @staticmethod
    def service_check() -> p.Result[p.Ldif.AclResponse]:
        """Return a minimal ACL response for service wiring checks."""
        return flext_ldif.r[p.Ldif.AclResponse].ok(
            flext_ldif.m.Ldif.AclResponse(
                acls=[], statistics=flext_ldif.m.Ldif.Statistics()
            ),
        )

    def extract_acls_from_entry(
        self,
        entry: p.Ldif.Entry,
        server_type: str,
    ) -> p.Result[p.Ldif.AclResponse]:
        """Extract ACLs from entry using server-specific attribute names.

        Returns:
            The resulting ``p.Result[p.Ldif.AclResponse]``.

        """
        try:
            normalized_server_type = flext_ldif.u.Ldif.normalize_server_type(
                server_type
            )
        except flext_ldif.c.EXC_TYPE_VALIDATION as error:
            return flext_ldif.r[p.Ldif.AclResponse].fail(str(error), exception=error)
        resolved = self.acl(normalized_server_type)
        if resolved.failure:
            return flext_ldif.r[p.Ldif.AclResponse].from_failure(resolved)
        acl_server = resolved.value
        acls: MutableSequence[p.Ldif.Acl] = []
        for attribute_name in acl_server.resolve_acl_attributes():
            for acl_value in flext_ldif.u.Ldif.resolve_attribute_values(
                entry, attribute_name
            ):
                parse_result = acl_server.parse_server(acl_value)
                if parse_result.failure:
                    return flext_ldif.r[p.Ldif.AclResponse].from_failure(parse_result)
                acls.append(parse_result.value)
        return flext_ldif.r[p.Ldif.AclResponse].ok(
            flext_ldif.m.Ldif.AclResponse(
                acls=acls,
                statistics=flext_ldif.m.Ldif.Statistics(
                    processed_entries=1,
                    acls_extracted=len(acls),
                ),
            ),
        )

    def parse_acl_string(
        self,
        acl_string: str,
        server_type: str,
    ) -> p.Result[p.Ldif.Acl]:
        """Parse ACL string using server-specific servers.

        Returns:
            The resulting ``p.Result[p.Ldif.Acl]``.

        """
        try:
            normalized_server_type = flext_ldif.u.Ldif.normalize_server_type(
                server_type
            )
        except flext_ldif.c.EXC_TYPE_VALIDATION as error:
            return flext_ldif.r[p.Ldif.Acl].fail(str(error), exception=error)
        return self.acl(normalized_server_type).flat_map(
            lambda server: server.parse_server(acl_string).map(
                lambda acl: acl  # m.Acl is structurally compatible with p.Acl
            )
        )


__all__: list[str] = ["FlextLdifAcl"]
