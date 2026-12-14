"""Public Active Directory ACL round-trip tests.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import base64

import flext_infra

import tests
from tests import c, p


class TestsFlextLdifAdAclRoundTrip:
    """Preserve AD ACL representation through the public facade."""

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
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
        acl = tests.tm.ok(api.parse_acl_string(acl_line, server_type=server_type))
        writer = tests.tm.ok(api.acl(server_type))
        tests.tm.that(tests.tm.ok(writer.write(acl)), eq=acl_line)

    @staticmethod
    def test_ad_acl_write_keeps_support_for_unprefixed_sddl(
        api: p.Ldif.LdifClient,
    ) -> None:
        """A bare SDDL value still receives the AD attribute name."""
        server_type = c.Ldif.ServerTypes.AD.value
        sddl = "D:(A;;RPWP;;;AU)"
        acl = tests.tm.ok(api.parse_acl_string(sddl, server_type=server_type))
        writer = tests.tm.ok(api.acl(server_type))
        tests.tm.that(
            tests.tm.ok(writer.write(acl)), eq=f"nTSecurityDescriptor: {sddl}"
        )
