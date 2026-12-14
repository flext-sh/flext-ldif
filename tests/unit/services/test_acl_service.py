"""Data-driven unit tests for the public LDIF ACL facade.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections import UserDict

import flext_infra

import tests
from tests import c, p, t, u


class TestsFlextLdifAclService:
    """Cover ACL behavior through the public ldif facade."""

    @staticmethod
    def test_parse_openldap1_constructs_permission_values(
        api: p.Ldif.LdifClient,
    ) -> None:
        """An OpenLDAP read grant produces concrete, readable permission fields."""
        acl = tests.tm.ok(
            api.parse_acl_string(
                "access to * by * read",
                server_type=c.Tests.OPENLDAP1,
            ),
        )
        permissions = tests.tm.not_none(acl.permissions)
        tests.tm.that(permissions, is_=tests.m.Ldif.AclPermissions)
        tests.tm.ok(permissions.read)
        tests.tm.ok(permissions.search)
        tests.tm.fail(permissions.write)

    @flext_infra.FlextInfraTestRunner.nodes.fixture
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
        tests.tm.that(resp, is_=tests.m.Ldif.AclResponse)
        tests.tm.that(len(resp.acls), eq=c.Tests.ACL_SERVICE_CHECK_EMPTY_ACLS)

    @staticmethod
    def test_evaluate_empty_acls_denies_access(svc: p.Ldif.LdifClient) -> None:
        """Test evaluate empty acls denies access."""
        result = svc.evaluate_acl_context([], {})
        eval_result = u.Tests.assert_success(result)
        tests.tm.fail(eval_result.granted)

    @staticmethod
    def test_evaluate_no_permissions_required_grants_access(
        svc: p.Ldif.LdifClient,
    ) -> None:
        """Test evaluate no permissions required grants access."""
        acl = tests.m.Ldif.Acl(name="test-acl")
        permissions_dict = dict(c.Tests.ACL_PERMISSIONS_EMPTY)
        result = svc.evaluate_acl_context([acl], permissions_dict)
        eval_result = u.Tests.assert_success(result)
        tests.tm.ok(eval_result.granted)

    @staticmethod
    def test_evaluate_with_dict_permissions_read_only(
        svc: p.Ldif.LdifClient,
    ) -> None:
        """Test evaluate with dict permissions read only."""
        permissions_dict = dict(c.Tests.ACL_PERMISSIONS_READ_ONLY)
        result = svc.evaluate_acl_context([], permissions_dict)
        eval_result = u.Tests.assert_success(result)
        tests.tm.fail(eval_result.granted)

    @staticmethod
    def test_evaluate_with_acl_permissions_model(svc: p.Ldif.LdifClient) -> None:
        """Test evaluate with acl permissions model."""
        perms = tests.m.Ldif.AclPermissions(read=True)
        result = svc.evaluate_acl_context([], perms)
        eval_result = u.Tests.assert_success(result)
        tests.tm.fail(eval_result.granted)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "required",
        [c.Tests.ACL_PERMISSIONS_EMPTY, c.Tests.ACL_PERMISSIONS_READ_ONLY],
    )
    def test_evaluate_preserves_model_and_mutable_mapping_inputs(
        svc: p.Ldif.LdifClient,
        required: t.BoolMapping,
    ) -> None:
        """Native permission models and mutable mappings retain their semantics."""
        permissions = tests.m.Ldif.AclPermissions.model_validate(dict(required))
        acl = tests.m.Ldif.Acl(name="permission-contract", permissions=permissions)
        for supplied in (permissions, UserDict(required)):
            evaluation = tests.tm.ok(svc.evaluate_acl_context([acl], supplied))
            tests.tm.ok(evaluation.granted)
            tests.tm.that(tests.tm.not_none(evaluation.matched_acl).name, eq=acl.name)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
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
        tests.tm.ok(bool(scenario))
        tests.tm.fail(result)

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
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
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
        tests.tm.ok(bool(scenario))
        u.Tests.assert_success(result)

    @staticmethod
    def test_extract_acls_from_entry_with_aci_attribute(
        svc: p.Ldif.LdifClient,
    ) -> None:
        """Test extract acls from entry with aci attribute."""
        entry = tests.m.Ldif.Entry(
            dn=tests.m.Ldif.DN(value=c.Tests.ACL_ENTRY_DN),
            attributes=tests.m.Ldif.Attributes.model_validate({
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
        entry = tests.m.Ldif.Entry(
            dn=tests.m.Ldif.DN(value=c.Tests.ACL_ENTRY_DN),
            attributes=tests.m.Ldif.Attributes.model_validate({
                "attributes": {"cn": ["test"]},
            }),
        )
        result = svc.extract_acls_from_entry(entry, c.Tests.OID)
        resp = u.Tests.assert_success(result)
        tests.tm.that(len(resp.acls), eq=0)

    @staticmethod
    def test_extract_acls_from_entry_with_oud_aci_attribute(
        svc: p.Ldif.LdifClient,
    ) -> None:
        """Test extract acls from entry with oud aci attribute."""
        entry = tests.m.Ldif.Entry(
            dn=tests.m.Ldif.DN(value=c.Tests.ACL_ENTRY_DN),
            attributes=tests.m.Ldif.Attributes.model_validate({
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
        acl = tests.m.Ldif.Acl(
            name="test-acl", permissions=tests.m.Ldif.AclPermissions(read=True)
        )
        required = tests.m.Ldif.AclPermissions(read=True)
        result = svc.evaluate_acl_context([acl], required)
        eval_result = u.Tests.assert_success(result)
        tests.tm.ok(eval_result.granted)

    @staticmethod
    def test_evaluate_acl_denies_when_no_acl_matches_permissions(
        svc: p.Ldif.LdifClient,
    ) -> None:
        """Test evaluate acl denies when no acl matches permissions."""
        acl = tests.m.Ldif.Acl(
            name="test-acl", permissions=tests.m.Ldif.AclPermissions(read=False)
        )
        required = tests.m.Ldif.AclPermissions(read=True)
        result = svc.evaluate_acl_context([acl], required)
        eval_result = u.Tests.assert_success(result)
        tests.tm.fail(eval_result.granted)

    @staticmethod
    def test_evaluate_acl_with_null_permissions_denies(
        svc: p.Ldif.LdifClient,
    ) -> None:
        """Test evaluate acl with null permissions denies."""
        acl = tests.m.Ldif.Acl(name="no-perms-acl")
        required = tests.m.Ldif.AclPermissions(read=True)
        result = svc.evaluate_acl_context([acl], required)
        eval_result = u.Tests.assert_success(result)
        tests.tm.fail(eval_result.granted)

    @staticmethod
    def test_extract_acls_from_entry_with_failed_parse(
        svc: p.Ldif.LdifClient,
    ) -> None:
        """An invalid OpenLDAP ACL propagates as the first parse failure."""
        entry = tests.m.Ldif.Entry(
            dn=tests.m.Ldif.DN(value=c.Tests.ACL_ENTRY_DN),
            attributes=tests.m.Ldif.Attributes.model_validate({
                "attributes": {"aci": [c.Tests.ACL_INVALID_SERVER_TYPE]},
            }),
        )
        result = svc.extract_acls_from_entry(entry, c.Tests.OPENLDAP)
        u.Tests.assert_failure(result)
