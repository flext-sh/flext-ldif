"""Flext ldif servers oud utilities module.

Copyright (c) 2026 FLEXT Team. All rights reserved.
src/flext_ldif/_utilities/flext_ldif_servers_oud_utilities
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import flext_ldif
from flext_ldif import p


class FlextLdifUtilitiesServersOud:
    """Oracle Unified Directory-specific utilities."""

    @staticmethod
    def resolve_parser_config() -> p.Ldif.AciParserConfig:
        """Create AciParserConfig for OUD ACL parsing.

        Returns:
            The resulting ``m.Ldif.AciParserConfig``.

        """
        config: p.Ldif.AciParserConfig = (
            flext_ldif.m.Ldif.AciParserConfig.model_validate({
                "server_type": flext_ldif.c.Ldif.ServerTypes.OUD,
                "aci_prefix": "aci:",
                "version_acl_pattern": flext_ldif.c.Ldif.ACL_VERSION_ACL_PATTERN,
                "targetattr_pattern": flext_ldif.c.Ldif.ACL_TARGETATTR_PATTERN,
                "allow_deny_pattern": flext_ldif.c.Ldif.ACL_ALLOW_DENY_PATTERN,
                "bind_patterns": flext_ldif.c.Ldif.ACL_BIND_PATTERNS,
                "permission_map": dict(flext_ldif.c.Ldif.ACL_PERMISSION_TOKEN_MAP),
                "special_subjects": {},
                "extra_patterns": {
                    "targetscope": flext_ldif.c.Ldif.ACL_TARGETSCOPE_PATTERN,
                    "targattrfilters": flext_ldif.c.Ldif.ACL_TARGATTRFILTERS_PATTERN,
                    "targetcontrol": flext_ldif.c.Ldif.ACL_TARGETCONTROL_PATTERN,
                    "extop": flext_ldif.c.Ldif.ACL_EXTOP_PATTERN,
                    "ip": flext_ldif.c.Ldif.ACL_IP_PATTERN,
                    "dns": flext_ldif.c.Ldif.ACL_DNS_PATTERN,
                    "dayofweek": flext_ldif.c.Ldif.ACL_DAYOFWEEK_PATTERN,
                    "timeofday": flext_ldif.c.Ldif.ACL_TIMEOFDAY_PATTERN,
                    "authmethod": flext_ldif.c.Ldif.ACL_AUTHMETHOD_PATTERN,
                    "ssf": flext_ldif.c.Ldif.ACL_SSF_PATTERN,
                },
            })
        )
        return config


__all__: list[str] = ["FlextLdifUtilitiesServersOud"]
