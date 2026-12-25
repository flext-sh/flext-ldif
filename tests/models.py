"""Test model definitions composing src models for centralized test objects.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Annotated, ClassVar

from flext_tests import m as flext_tests_m

from flext_ldif import m
from tests import t


class TestsFlextLdifModels(flext_tests_m, m):
    """Test models composed from the project and shared test namespaces."""

    class Tests(flext_tests_m.Tests):
        """Test fixture models namespace."""

        class _Frozen(m.BaseModel):
            """Base for every frozen test model in this namespace."""

            model_config: ClassVar[t.ConfigDict] = m.ConfigDict(frozen=True)

        class _CanHandleCase(_Frozen):
            """Shared fields for can_handle-style detection cases."""

            scenario: Annotated[
                str,
                m.Field(description="Scenario identifier"),
            ]
            expected_can_handle: Annotated[
                bool,
                m.Field(description="Expected can_handle result"),
            ]

        class _SchemaCase(_CanHandleCase):
            """Shared OID/NAME parsed-value expectations."""

            expected_oid: Annotated[
                str | None,
                m.Field(description="Expected parsed OID"),
            ] = None
            expected_name: Annotated[
                str | None,
                m.Field(description="Expected parsed name"),
            ] = None

        class LdifTestData(m.Value):
            """Test data for LDIF utilities."""

            id: Annotated[
                str,
                m.Field(
                    description="Unique identifier for the test data entry",
                ),
            ]
            server_type: Annotated[
                str,
                m.Field(
                    description="Type of server associated with the entry",
                ),
            ]
            dn: Annotated[
                str,
                m.Field(
                    description="Distinguished name of the LDAP entry",
                ),
            ]
            attributes: Annotated[
                t.StrSequenceMapping,
                m.Field(
                    description="LDAP attributes mapped to their values",
                ),
            ]

        class FixtureMetadata(_Frozen):
            """Metadata about a discovered fixture file."""

            server_type: Annotated[
                t.Tests.FixtureServer,
                m.Field(description="Fixture server identifier"),
            ]
            fixture_type: Annotated[
                t.Tests.FixtureKind,
                m.Field(description="Fixture category identifier"),
            ]
            file_path: Annotated[
                Path,
                m.Field(description="Fixture file path"),
            ]
            line_count: Annotated[
                int,
                m.Field(
                    description="Number of lines in the fixture file",
                ),
            ]
            entry_count: Annotated[
                int,
                m.Field(
                    description="Number of LDIF entries in the fixture",
                ),
            ]
            size_bytes: Annotated[
                int,
                m.Field(description="Fixture file size in bytes"),
            ]

        class AttributeTestCase(_SchemaCase):
            """Unified test case for attribute detection."""

            attr_definition: Annotated[
                str,
                m.Field(description="Attribute definition"),
            ]

        class ObjectClassTestCase(_SchemaCase):
            """Unified test case for objectClass detection."""

            oc_definition: Annotated[
                str,
                m.Field(description="ObjectClass definition"),
            ]
            expected_kind: Annotated[
                str | None,
                m.Field(description="Expected parsed objectClass kind"),
            ] = None

        class EntryTestCase(_CanHandleCase):
            """Unified test case for entry detection."""

            entry_dn: Annotated[str, m.Field(description="Entry DN")]
            attributes: Annotated[
                t.MutableStrSequenceMapping,
                m.Field(description="Entry attributes"),
            ]

        class ProtocolServer(_Frozen):
            """Server implementation for protocol testing."""

            name: Annotated[
                str,
                m.Field(description="Implementation name"),
            ]
            server_class: Annotated[
                type,
                m.Field(description="Server class"),
            ]
            schema_class: Annotated[
                type,
                m.Field(description="Schema class"),
            ]
            fixture_servers: Annotated[
                Sequence[t.Tests.FixtureServer],
                m.Field(
                    description="Servers covered by the implementation",
                ),
            ] = ()

        class SchemaExpectations(_Frozen):
            """Expected observable properties of one parsed schema definition.

            Carries the domain meaning "what the parsed schema node must look like";
            fields left as ``None`` are not asserted.
            """

            oid: Annotated[
                str | None,
                m.Field(description="Expected parsed OID"),
            ] = None
            name: Annotated[
                str | None,
                m.Field(description="Expected parsed NAME"),
            ] = None
            desc: Annotated[
                str | None,
                m.Field(description="Expected parsed DESC"),
            ] = None
            syntax: Annotated[
                str | None,
                m.Field(description="Expected attribute SYNTAX"),
            ] = None
            single_value: Annotated[
                bool | None,
                m.Field(description="Expected attribute SINGLE-VALUE flag"),
            ] = None
            length: Annotated[
                int | None,
                m.Field(description="Expected attribute syntax length"),
            ] = None
            kind: Annotated[
                str | None,
                m.Field(description="Expected objectClass KIND"),
            ] = None
            sup: Annotated[
                str | None,
                m.Field(description="Expected objectClass SUP"),
            ] = None
            must: Annotated[
                Sequence[str] | None,
                m.Field(description="Expected objectClass MUST attributes"),
            ] = None
            may: Annotated[
                Sequence[str] | None,
                m.Field(description="Expected objectClass MAY attributes"),
            ] = None

        class AclTestCase(_Frozen):
            """Unified test case for ACL handling."""

            scenario: Annotated[str, m.Field(description="ACL scenario")]
            acl_line: Annotated[
                str | None,
                m.Field(description="ACL line"),
            ] = None
            expected_can_handle: Annotated[
                bool,
                m.Field(description="Expected can_handle result"),
            ] = False
            expected_success: Annotated[
                bool,
                m.Field(description="Expected parse success"),
            ] = False


m = TestsFlextLdifModels

__all__: list[str] = ["TestsFlextLdifModels", "m"]
