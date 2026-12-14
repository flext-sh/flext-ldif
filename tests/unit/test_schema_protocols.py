"""Public schema contracts preserve parsed requirements and railway failures.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import flext_infra

import tests
from tests import c, p


class TestsFlextLdifProtocolsSchema:
    """Exercise schema payloads through the public facade and protocol types."""

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "server_type",
        [c.Ldif.ServerTypes.RFC, c.Ldif.ServerTypes.OID, c.Ldif.ServerTypes.OUD],
    )
    def test_schema_server_exposes_requirements(
        server_type: c.Ldif.ServerTypes,
    ) -> None:
        """The public parser exposes required and optional attributes directly."""
        server: p.Ldif.SchemaServer = tests.ldif.schema_server(server_type).unwrap()
        tests.tm.ok(isinstance(server, p.Ldif.SchemaServer))
        attribute: p.Ldif.SchemaAttribute = server.parse_attribute(
            "( 2.5.4.3 NAME 'cn' SUP name )"
        ).unwrap()
        tests.tm.that(attribute.oid, eq="2.5.4.3")
        tests.tm.that(attribute.name, eq="cn")
        definition = (
            "( 2.5.6.6 NAME 'person' SUP top STRUCTURAL "
            "MUST ( sn $ cn ) MAY description )"
        )
        parsed = server.parse_objectclass(definition).unwrap()
        tests.tm.ok(isinstance(parsed, p.Ldif.SchemaObjectClass))
        tests.tm.that(parsed.sup, eq="top")
        tests.tm.that(set(parsed.must or ()), eq={"sn", "cn"})
        tests.tm.that(list(parsed.may or ()), eq=["description"])
        written = server.write_objectclass(parsed).unwrap()
        roundtrip: p.Ldif.SchemaObjectClass = server.parse_objectclass(written).unwrap()
        tests.tm.that(roundtrip.oid, eq=parsed.oid)
        tests.tm.that(roundtrip.sup, eq=parsed.sup)
        tests.tm.that(roundtrip.must, eq=parsed.must)
        tests.tm.that(roundtrip.may, eq=parsed.may)
        routed = server.parse_input(
            server.write(tests.m.Ldif.SchemaObjectClass.model_validate(parsed)).unwrap()
        ).unwrap()
        tests.tm.ok(isinstance(routed, p.Ldif.SchemaObjectClass))
        tests.tm.that(routed.oid, eq=parsed.oid)
        tests.tm.that(routed.name, eq=parsed.name)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "superiors",
        [None, "top", ["top", "person"]],
    )
    def test_objectclass_model_satisfies_readonly_contract(
        superiors: str | list[str] | None,
    ) -> None:
        """All model-supported superior shapes satisfy the same upstream contract."""
        payload: p.Ldif.SchemaObjectClass = tests.m.Ldif.SchemaObjectClass(
            oid="1.3.6.1.4.1.55555.1",
            name="contractPerson",
            sup=superiors,
            must=None,
            may=None,
        )
        tests.tm.ok(isinstance(payload, p.Ldif.SchemaObjectClass))
        tests.tm.that(payload.sup, eq=superiors)
        tests.tm.that(payload.must, none=True)
        tests.tm.that(payload.may, none=True)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "definition", ["", "NAME 'missingOid'"]
    )
    def test_parse_routes_preserve_failure_details(definition: str) -> None:
        """Routing to a union result preserves the parser's error metadata."""
        server: p.Ldif.SchemaServer = tests.ldif.schema_server(
            c.Ldif.ServerTypes.RFC
        ).unwrap()
        direct = server.parse_attribute(definition)
        routed = server.parse_server(definition)
        tests.tm.ok(direct.failure)
        tests.tm.ok(routed.failure)
        tests.tm.that(routed.error, eq=direct.error)
        tests.tm.that(routed.error_code, eq=direct.error_code)
        tests.tm.that(routed.error_data, eq=direct.error_data)
        tests.tm.that(type(routed.exception), eq=type(direct.exception))
