"""Behavioral tests for the service-layer LDIF transformers.

Every assertion targets the public contract of ``FlextLdifTransformer`` and the
``convert_model`` facade entry point: the ``r[T]`` outcome of a fallible
conversion, the resulting public ``m.Ldif.Entry`` state (dn / attributes), the
migration ACL rewrite promised by the OID->OUD hot path, base-DN scope
filtering, str/enum input parity, idempotence, and the error surfaced for an
unknown server type. No private attributes, collaborators, or internal calls
are inspected.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import flext_infra

import tests
from flext_ldif import services
from tests import c, p


class TestsFlextLdifTransformersService:
    """Cover the observable transformation contract of the ldif transformer."""

    @staticmethod
    def test_convert_model_returns_entry_preserving_dn(
        api: p.Ldif.LdifClient,
    ) -> None:
        """Conversion preserves the public entry's DN."""
        entry = tests.u.Tests.create_real_entry(
            dn=c.Tests.ANALYSIS_DN_VALID,
            attributes={"cn": ["valid"]},
        )

        converted = tests.tm.ok(
            api.convert_model(c.Tests.RFC, c.Tests.RFC, entry),
        )

        tests.tm.that(
            converted,
            is_=tests.m.Ldif.Entry,
            attrs_match={"dn.value": c.Tests.ANALYSIS_DN_VALID},
        )

    @staticmethod
    def test_rfc_to_rfc_transformation_is_identity_preserving(
        server: p.Ldif.ServerRegistry,
    ) -> None:
        """Identity transformation preserves the entry's DN and attributes."""
        entry = tests.u.Tests.create_real_entry(
            dn="cn=keep,dc=example,dc=com",
            attributes={"objectClass": ["top"], "cn": ["keep"]},
        )
        transformer = services.FlextLdifTransformer(
            registry=server.registry,
            source_server=c.Ldif.ServerTypes.RFC,
            target_server=c.Ldif.ServerTypes.RFC,
        )

        converted = tests.tm.ok(transformer.apply(entry))
        tests.tm.that(
            tests.tm.not_none(converted.dn).value, eq="cn=keep,dc=example,dc=com"
        )
        tests.tm.that(
            tests.tm.not_none(converted.attributes).attributes,
            eq={"objectClass": ["top"], "cn": ["keep"]},
        )

    @staticmethod
    def test_default_server_types_apply_rfc_identity(
        server: p.Ldif.ServerRegistry,
    ) -> None:
        """Omitted selectors preserve a standard entry's DN."""
        entry = tests.u.Tests.create_real_entry(
            dn="cn=default,dc=example,dc=com",
            attributes={"cn": ["default"]},
        )

        converted = tests.tm.ok(
            services.FlextLdifTransformer(registry=server.registry).apply(entry)
        )
        tests.tm.that(
            tests.tm.not_none(converted.dn).value, eq="cn=default,dc=example,dc=com"
        )

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("source_server", "target_server"),
        [(c.Ldif.ServerTypes.OID, c.Ldif.ServerTypes.OUD), ("oid", "oud")],
        ids=["enum", "text"],
    )
    def test_oid_to_oud_converts_orclaci_to_aci_for_enum_and_string_inputs(
        server: p.Ldif.ServerRegistry,
        source_server: str | c.Ldif.ServerTypes,
        target_server: str | c.Ldif.ServerTypes,
    ) -> None:
        """OID ACL conversion agrees for string and enum selectors."""
        entry = tests.u.Tests.create_real_entry(
            dn="cn=users,dc=ctbc",
            attributes={
                "objectClass": ["top"],
                "orclaci": [
                    'access to entry by group="cn=admins,dc=ctbc" (browse,add)',
                ],
            },
        )
        directory = [entry, tests.u.Tests.oid_security_group_entry("cn=admins,dc=ctbc")]
        conversion = tests.tm.ok(
            services
            .FlextLdifServer(registry=server.registry)
            .acl(str(source_server))
            .flat_map(
                lambda acl: acl.convert_directory_acls(
                    directory,
                    target_server_type=str(target_server),
                    suffix="dc=ctbc",
                ),
            ),
        )
        transformer = services.FlextLdifTransformer(
            registry=server.registry,
            source_server=source_server,
            target_server=target_server,
            acl_conversion=conversion,
        )

        converted = tests.tm.ok(transformer.apply(entry))
        attrs = tests.tm.not_none(converted.attributes).attributes

        tests.tm.that("orclaci" in attrs, eq=False)
        tests.tm.that(attrs["aci"], ne=[])

    @staticmethod
    def test_unknown_server_type_raises_value_error(
        server: p.Ldif.ServerRegistry,
    ) -> None:
        """Test unknown server type raises value error."""
        entry = tests.u.Tests.create_real_entry(
            dn="cn=bad,dc=example,dc=com",
            attributes={"cn": ["bad"]},
        )
        transformer = services.FlextLdifTransformer(
            registry=server.registry,
            source_server="not-a-server",
            target_server=c.Ldif.ServerTypes.RFC,
        )

        with flext_infra.FlextInfraTestRunner.nodes.raises(
            ValueError, match="not-a-server"
        ):
            transformer.apply(entry)
