"""Data-driven unit tests for the public LDIF ACL facade.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import base64
from collections import UserDict

from tests import c, m, p, t, tm, u


class TestsFlextLdifAclAdService:
    """Cover AD ACL behavior through the public ldif facade."""

    @staticmethod
    @c.Tests.MARK.parametrize(
        "acl_line",
        [
            "nTSecurityDescriptor: D:(A;;RPWP;;;AU)",
            "NTSECURITYDESCRIPTOR: D:(A;;RPWP;;;AU)",
            (
                "nTSecurityDescriptor:: "
                f"{base64.b64encode('D:(A;;RPWP;;;AU)'.encode('utf-16-le')).decode()}"
            ),
        ],
        ids=["plain", "attribute_case", "base64"],
    )
    def test_ad_acl_round_trip_preserves_original_line(
        api: p.Ldif.LdifClient,
        acl_line: str,
    ) -> None:
        """AD ACL serialization preserves the parsed attribute and encoding."""
        server_type = c.Ldif.ServerTypes.AD.value
        acl = tm.ok(api.parse_acl_string(acl_line, server_type=server_type))
        writer = tm.ok(api.acl(server_type))
        tm.that(tm.ok(writer.write(acl)), eq=acl_line)

    @staticmethod
    def test_ad_acl_write_keeps_support_for_unprefixed_sddl(
        api: p.Ldif.LdifClient,
    ) -> None:
        """A bare SDDL value still receives the AD attribute name."""
        server_type = c.Ldif.ServerTypes.AD.value
        sddl = "D:(A;;RPWP;;;AU)"
        acl = tm.ok(api.parse_acl_string(sddl, server_type=server_type))
        writer = tm.ok(api.acl(server_type))
        tm.that(tm.ok(writer.write(acl)), eq=f"nTSecurityDescriptor: {sddl}")


class TestsFlextLdifAclService:
    """Cover ACL behavior through the public ldif facade."""

    @staticmethod
    def test_parse_openldap1_constructs_permission_values(
        api: p.Ldif.LdifClient,
    ) -> None:
        """An OpenLDAP read grant produces concrete, readable permission fields."""
        acl = tm.ok(
            api.parse_acl_string(
                "access to * by * read",
                server_type=c.Tests.OPENLDAP1,
            ),
        )
        permissions = tm.not_none(acl.permissions)
        tm.that(permissions, is_=m.Ldif.AclPermissions)
        tm.ok(permissions.read)
        tm.ok(permissions.search)
        tm.fail(permissions.write)

    @u.Tests.fixture
    @staticmethod
    def svc(api: p.Ldif.LdifClient) -> p.Ldif.LdifClient:
        """Provide ``svc``.

        Returns:
            The resulting ``p.Ldif.LdifClient``.

        """
        return api

    @staticmethod
    def test_service_check_returns_empty_response(svc: p.Ldif.LdifClient) -> None:
        """Test service check returns empty response."""
        result = svc.service_check()
        resp = u.Tests.assert_success(result)
        tm.that(resp, is_=m.Ldif.AclResponse)
        tm.that(len(resp.acls), eq=c.Tests.ACL_SERVICE_CHECK_EMPTY_ACLS)

    @staticmethod
    def test_evaluate_empty_acls_denies_access(svc: p.Ldif.LdifClient) -> None:
        """Test evaluate empty acls denies access."""
        result = svc.evaluate_acl_context([], {})
        eval_result = u.Tests.assert_success(result)
        tm.fail(eval_result.granted)

    @staticmethod
    def test_evaluate_no_permissions_required_grants_access(
        svc: p.Ldif.LdifClient,
    ) -> None:
        """Test evaluate no permissions required grants access."""
        acl = m.Ldif.Acl(name="test-acl")
        permissions_dict = dict(c.Tests.ACL_PERMISSIONS_EMPTY)
        result = svc.evaluate_acl_context([acl], permissions_dict)
        eval_result = u.Tests.assert_success(result)
        tm.ok(eval_result.granted)

    @staticmethod
    def test_evaluate_with_dict_permissions_read_only(
        svc: p.Ldif.LdifClient,
    ) -> None:
        """Test evaluate with dict permissions read only."""
        permissions_dict = dict(c.Tests.ACL_PERMISSIONS_READ_ONLY)
        result = svc.evaluate_acl_context([], permissions_dict)
        eval_result = u.Tests.assert_success(result)
        tm.fail(eval_result.granted)

    @staticmethod
    def test_evaluate_with_acl_permissions_model(svc: p.Ldif.LdifClient) -> None:
        """Test evaluate with acl permissions model."""
        perms = m.Ldif.AclPermissions(read=True)
        result = svc.evaluate_acl_context([], perms)
        eval_result = u.Tests.assert_success(result)
        tm.fail(eval_result.granted)

    @staticmethod
    @c.Tests.MARK.parametrize(
        "required",
        [c.Tests.ACL_PERMISSIONS_EMPTY, c.Tests.ACL_PERMISSIONS_READ_ONLY],
    )
    def test_evaluate_preserves_model_and_mutable_mapping_inputs(
        svc: p.Ldif.LdifClient,
        required: t.BoolMapping,
    ) -> None:
        """Native permission models and mutable mappings retain their semantics."""
        permissions = m.Ldif.AclPermissions.model_validate(dict(required))
        acl = m.Ldif.Acl(name="permission-contract", permissions=permissions)
        for supplied in (permissions, UserDict(required)):
            evaluation = tm.ok(svc.evaluate_acl_context([acl], supplied))
            tm.ok(evaluation.granted)
            tm.that(tm.not_none(evaluation.matched_acl).name, eq=acl.name)

    @staticmethod
    @c.Tests.MARK.parametrize(
        ("scenario", "acl_string", "server_type"),
        tuple(
            (scenario, case[0], case[1])
            for scenario, case in c.Tests.ACL_PARSE_FAILURE_CASES.items()
        ),
    )
    def test_parse_acl_string_failure_cases(
        scenario: str,
        acl_string: str,
        server_type: str,
        svc: p.Ldif.LdifClient,
    ) -> None:
        """Test parse acl string failure cases."""
        result = svc.parse_acl_string(acl_string, server_type)
        tm.ok(bool(scenario))
        tm.fail(result)

    @staticmethod
    def test_parse_acl_string_oud_succeeds(svc: p.Ldif.LdifClient) -> None:
        """Test parse acl string oud succeeds."""
        result = svc.parse_acl_string(c.Tests.ACL_OUD_STRING, c.Tests.OUD)
        u.Tests.assert_success(result)

    @staticmethod
    def test_parse_acl_string_oid_succeeds(svc: p.Ldif.LdifClient) -> None:
        """Test parse acl string oid succeeds."""
        result = svc.parse_acl_string(c.Tests.ACL_OID_STRING, c.Tests.OID)
        u.Tests.assert_success(result)

    @staticmethod
    @c.Tests.MARK.parametrize(
        ("scenario", "acl_string", "server_type"),
        tuple((sc, data[0], data[1]) for sc, data in c.Tests.ACL_SERVER_CASES.items()),
    )
    def test_parse_acl_string_parametrized(
        scenario: str,
        acl_string: str,
        server_type: str,
        svc: p.Ldif.LdifClient,
    ) -> None:
        """Test parse acl string parametrized."""
        result = svc.parse_acl_string(acl_string, server_type)
        tm.ok(bool(scenario))
        u.Tests.assert_success(result)

    @staticmethod
    def test_extract_acls_from_entry_with_aci_attribute(
        svc: p.Ldif.LdifClient,
    ) -> None:
        """Test extract acls from entry with aci attribute."""
        entry = m.Ldif.Entry(
            dn=m.Ldif.DN(value=c.Tests.ACL_ENTRY_DN),
            attributes=m.Ldif.Attributes.model_validate({
                "attributes": {"orclaci": [c.Tests.ACL_ENTRY_ORCLACI_VALUE]},
            }),
        )
        result = svc.extract_acls_from_entry(entry, c.Tests.OID)
        u.Tests.assert_success(result)

    @staticmethod
    def test_extract_acls_from_entry_with_no_acl_attrs(
        svc: p.Ldif.LdifClient,
    ) -> None:
        """Test extract acls from entry with no acl attrs."""
        entry = m.Ldif.Entry(
            dn=m.Ldif.DN(value=c.Tests.ACL_ENTRY_DN),
            attributes=m.Ldif.Attributes.model_validate({
                "attributes": {"cn": ["test"]},
            }),
        )
        result = svc.extract_acls_from_entry(entry, c.Tests.OID)
        resp = u.Tests.assert_success(result)
        tm.that(len(resp.acls), eq=0)

    @staticmethod
    def test_extract_acls_from_entry_with_oud_aci_attribute(
        svc: p.Ldif.LdifClient,
    ) -> None:
        """Test extract acls from entry with oud aci attribute."""
        entry = m.Ldif.Entry(
            dn=m.Ldif.DN(value=c.Tests.ACL_ENTRY_DN),
            attributes=m.Ldif.Attributes.model_validate({
                "attributes": {"aci": [c.Tests.ACL_ENTRY_ACI_VALUE]},
            }),
        )
        result = svc.extract_acls_from_entry(entry, c.Tests.OUD)
        u.Tests.assert_success(result)

    @staticmethod
    def test_evaluate_acl_grants_when_acl_has_matching_permissions(
        svc: p.Ldif.LdifClient,
    ) -> None:
        """Test evaluate acl grants when acl has matching permissions."""
        acl = m.Ldif.Acl(name="test-acl", permissions=m.Ldif.AclPermissions(read=True))
        required = m.Ldif.AclPermissions(read=True)
        result = svc.evaluate_acl_context([acl], required)
        eval_result = u.Tests.assert_success(result)
        tm.ok(eval_result.granted)

    @staticmethod
    def test_evaluate_acl_denies_when_no_acl_matches_permissions(
        svc: p.Ldif.LdifClient,
    ) -> None:
        """Test evaluate acl denies when no acl matches permissions."""
        acl = m.Ldif.Acl(name="test-acl", permissions=m.Ldif.AclPermissions(read=False))
        required = m.Ldif.AclPermissions(read=True)
        result = svc.evaluate_acl_context([acl], required)
        eval_result = u.Tests.assert_success(result)
        tm.fail(eval_result.granted)

    @staticmethod
    def test_evaluate_acl_with_null_permissions_denies(
        svc: p.Ldif.LdifClient,
    ) -> None:
        """Test evaluate acl with null permissions denies."""
        acl = m.Ldif.Acl(name="no-perms-acl")
        required = m.Ldif.AclPermissions(read=True)
        result = svc.evaluate_acl_context([acl], required)
        eval_result = u.Tests.assert_success(result)
        tm.fail(eval_result.granted)

    @staticmethod
    def test_extract_acls_from_entry_with_failed_parse(
        svc: p.Ldif.LdifClient,
    ) -> None:
        """An invalid OpenLDAP ACL propagates as the first parse failure."""
        entry = m.Ldif.Entry(
            dn=m.Ldif.DN(value=c.Tests.ACL_ENTRY_DN),
            attributes=m.Ldif.Attributes.model_validate({
                "attributes": {"aci": [c.Tests.ACL_INVALID_SERVER_TYPE]},
            }),
        )
        result = svc.extract_acls_from_entry(entry, c.Tests.OPENLDAP)
        u.Tests.assert_failure(result)
