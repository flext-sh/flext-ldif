"""Oracle Unified Directory (OUD) server-profile constants.

The OUD profile constants live in this server package, never in the shared
``c.Ldif`` facade (ADR-028 dialect isolation).

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import re
from types import MappingProxyType
from typing import TYPE_CHECKING

from flext_ldif._constants import FlextLdifConstantsBase, FlextLdifConstantsEnums
from flext_ldif.servers._rfc import FlextLdifConstantsServersRfc

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from typing import ClassVar

    from flext_ldif import t


class FlextLdifConstantsServersOud(FlextLdifConstantsServersRfc):
    """Oracle Unified Directory (OUD) server-profile constants."""

    DEFAULT_SSL_PORT: ClassVar[int] = 1636

    DEFAULT_PAGE_SIZE: ClassVar[int] = 1000

    MAX_LOG_LINE_LENGTH: ClassVar[int] = 200

    CANONICAL_NAME: ClassVar[str] = FlextLdifConstantsEnums.ServerTypes.OUD

    ALIASES: ClassVar[frozenset[str]] = frozenset({
        FlextLdifConstantsEnums.ServerTypes.OUD,
        *(
            alias
            for alias, server_type in (
                FlextLdifConstantsEnums.SERVER_TYPE_ALIASES.items()
            )
            if server_type == FlextLdifConstantsEnums.ServerTypes.OUD
        ),
    })

    CAN_NORMALIZE_FROM: ClassVar[frozenset[str]] = frozenset({
        FlextLdifConstantsEnums.ServerTypes.OUD,
        FlextLdifConstantsEnums.ServerTypes.RFC,
    })

    CAN_DENORMALIZE_TO: ClassVar[frozenset[str]] = frozenset({
        FlextLdifConstantsEnums.ServerTypes.OUD,
        FlextLdifConstantsEnums.ServerTypes.RFC,
    })

    ACL_FORMAT: ClassVar[str] = "aci"

    ACL_ATTRIBUTE_NAME: ClassVar[str] = "aci"

    PERMISSION_SELFWRITE: ClassVar[str] = "selfwrite"

    PERMISSION_SELF_WRITE: ClassVar[str] = "self_write"

    PERMISSION_PROXY: ClassVar[str] = "proxy"

    PERMISSION_ALL: ClassVar[str] = "all"

    ACL_PERMISSION_TOKEN_MAP: ClassVar[Mapping[str, str]] = MappingProxyType({
        PERMISSION_SELFWRITE: PERMISSION_SELF_WRITE,
    })
    """OUD ACI permission tokens mapped to their ``AclPermissions`` field names."""

    SUPPORTED_PERMISSIONS: ClassVar[frozenset[str]] = (
        FlextLdifConstantsServersRfc.SUPPORTED_PERMISSIONS
        | frozenset([PERMISSION_SELFWRITE, PERMISSION_PROXY, PERMISSION_ALL])
    )

    ACL_DEFAULT_NAME: ClassVar[str] = "OUD ACL"

    ACL_DEFAULT_VERSION: ClassVar[str] = "version 3.0"

    ACL_VERSION_PREFIX: ClassVar[str] = "(version 3.0"

    ACL_ALLOW_PREFIX: ClassVar[str] = "allow ("

    ACL_ACI_PREFIX: ClassVar[str] = "aci:"

    ACL_DS_CFG_PREFIX: ClassVar[str] = "ds-cfg-"

    ACL_TARGETATTR_PREFIX: ClassVar[str] = "targetattr="

    ACL_TARGETSCOPE_PREFIX: ClassVar[str] = "targetscope="

    ACL_SELF_SUBJECT: ClassVar[str] = "ldap:///self"

    ACL_ANONYMOUS_SUBJECT: ClassVar[str] = "ldap:///anyone"

    ACL_OPS_SEPARATOR: ClassVar[str] = ","

    ACL_SUBJECT_TYPE_BIND_RULES: ClassVar[str] = "bind_rules"

    ACL_BIND_RULE_TYPE_USERDN: ClassVar[str] = "userdn"

    ACL_BIND_RULE_TYPE_GROUPDN: ClassVar[str] = "groupdn"

    ACL_USERDN_PATTERN: ClassVar[str] = 'userdn\\s*=\\s*"ldap:///([^"]+)"'

    ACL_GROUPDN_PATTERN: ClassVar[str] = 'groupdn\\s*=\\s*"ldap:///([^"]+)"'

    ACL_TARGETATTR_PATTERN: ClassVar[str] = '\\(targetattr\\s*(!?=)\\s*"([^"]+)"\\)'

    ACL_TARGETSCOPE_PATTERN: ClassVar[str] = '\\(targetscope\\s*=\\s*"([^"]+)"\\)'

    ACL_VERSION_ACL_PATTERN: ClassVar[str] = 'version\\s+([\\d.]+);\\s*acl\\s+"([^"]+)"'

    ACL_ALLOW_DENY_PATTERN: ClassVar[str] = "(allow|deny)\\s+\\(([^)]+)\\)"

    ACL_TARGATTRFILTERS_PATTERN: ClassVar[str] = (
        '\\(targattrfilters\\s*=\\s*"([^"]+)"\\)'
    )

    ACL_TARGETCONTROL_PATTERN: ClassVar[str] = '\\(targetcontrol\\s*=\\s*"([^"]+)"\\)'

    ACL_EXTOP_PATTERN: ClassVar[str] = '\\(extop\\s*=\\s*"([^"]+)"\\)'

    ACL_IP_PATTERN: ClassVar[str] = 'ip\\s*=\\s*"([^"]+)"'

    ACL_DNS_PATTERN: ClassVar[str] = 'dns\\s*=\\s*"([^"]+)"'

    ACL_DAYOFWEEK_PATTERN: ClassVar[str] = 'dayofweek\\s*=\\s*"([^"]+)"'

    ACL_TIMEOFDAY_PATTERN: ClassVar[str] = 'timeofday\\s*([<>=!]+)\\s*"?(\\d+)"?'

    ACL_AUTHMETHOD_PATTERN: ClassVar[str] = 'authmethod\\s*=\\s*"?(\\w+)"?'

    ACL_SSF_PATTERN: ClassVar[str] = 'ssf\\s*([<>=!]+)\\s*"?(\\d+)"?'

    ACL_TIMEOFDAY_RE: ClassVar[t.Ldif.RegexPattern] = re.compile(ACL_TIMEOFDAY_PATTERN)

    ACL_SSF_RE: ClassVar[t.Ldif.RegexPattern] = re.compile(ACL_SSF_PATTERN)

    ACL_BIND_RULE_TUPLE_LENGTH: ClassVar[int] = 2

    ACL_BIND_RULES_CONFIG: ClassVar[tuple[tuple[str, str, str | None], ...]] = (
        ("bind_ip", 'ip="{value}"', None),
        ("bind_dns", 'dns="{value}"', None),
        ("bind_dayofweek", 'dayofweek="{value}"', None),
        ("bind_timeofday", 'timeofday {operator} "{value}"', "="),
        ("authmethod", 'authmethod = "{value}"', None),
        ("ssf", 'ssf {operator} "{value}"', ">="),
    )

    ACL_TARGET_EXTENSIONS_CONFIG: ClassVar[tuple[tuple[str, str], ...]] = (
        ("targattrfilters", '(targattrfilters="{value}")'),
        ("targetcontrol", '(targetcontrol="{value}")'),
        ("extop", '(extop="{value}")'),
    )

    ACL_BIND_PATTERNS: ClassVar[Mapping[str, str]] = MappingProxyType({
        ACL_BIND_RULE_TYPE_USERDN: ACL_USERDN_PATTERN,
        ACL_BIND_RULE_TYPE_GROUPDN: ACL_GROUPDN_PATTERN,
    })

    ACL_SUBJECT_ATTR_SUFFIXES: ClassVar[Mapping[str, str]] = MappingProxyType({
        "dn_attr": "LDAPURL",
        "guid_attr": "USERDN",
        "group_attr": "GROUPDN",
    })
    """``userattr`` value suffix per attribute-based ACI subject type."""

    ACL_SUBJECT_BIND_OPERATORS: ClassVar[Mapping[str, str]] = MappingProxyType({
        FlextLdifConstantsEnums.AclSubjectType.USER: "userdn",
        FlextLdifConstantsEnums.AclSubjectType.GROUP: "groupdn",
        FlextLdifConstantsEnums.AclSubjectType.ROLE: "roledn",
    })
    """ACI bind operator per DN-based subject type; others bind as ``userdn``."""

    ACL_NORMALIZE_DNS_IN_VALUES: ClassVar[bool] = False

    DS_PRIVILEGE_NAME_KEY: ClassVar[str] = "ds_privilege_name"

    FORMAT_TYPE_KEY: ClassVar[str] = "format_type"

    FORMAT_TYPE_DS_PRIVILEGE: ClassVar[str] = "ds-privilege-name"

    SCHEMA_DN: ClassVar[str] = "cn=schema"

    SCHEMA_FIELD_ATTRIBUTE_TYPES: ClassVar[str] = "attributetypes"

    SCHEMA_FIELD_OBJECT_CLASSES: ClassVar[str] = "objectclasses"

    SCHEMA_FIELD_MATCHING_RULES: ClassVar[str] = "matchingrules"

    SCHEMA_FIELD_LDAP_SYNTAXES: ClassVar[str] = "ldapsyntaxes"

    ATTRIBUTE_FIELDS: ClassVar[frozenset[str]] = frozenset(["x_origin"])

    OBJECTCLASS_REQUIREMENTS: ClassVar[t.BoolMapping] = MappingProxyType({
        "requires_sup_for_auxiliary": True,
        "allows_multiple_sup": False,
        "requires_explicit_structural": True,
    })

    DEFAULT_ENCODING: ClassVar[str] = FlextLdifConstantsBase.DEFAULT_ENCODING

    OPERATIONAL_ATTRIBUTES: ClassVar[frozenset[str]] = frozenset([
        "createTimestamp",
        "modifyTimestamp",
        "creatorsName",
        "modifiersName",
        "entryUUID",
        "entryDN",
        "subschemaSubentry",
        "hasSubordinates",
        "pwdChangedTime",
        "pwdHistory",
        "pwdFailureTime",
        "ds-sync-hist",
        "ds-sync-state",
        "ds-pwp-account-disabled",
        "ds-cfg-backend-id",
    ])

    PRESERVE_ON_MIGRATION: ClassVar[frozenset[str]] = (
        FlextLdifConstantsServersRfc.PRESERVE_ON_MIGRATION
        | frozenset(["pwdChangedTime"])
    )

    BOOLEAN_ATTRIBUTES: ClassVar[frozenset[str]] = frozenset([
        "pwdlockout",
        "pwdmustchange",
        "pwdallowuserchange",
        "pwdexpirewarning",
        "pwdgraceauthnlimit",
        "pwdlockoutduration",
        "pwdmaxfailure",
        "pwdminage",
        "pwdmaxage",
        "pwdmaxlength",
        "pwdminlength",
    ])

    ATTRIBUTE_CASE_MAP: ClassVar[Mapping[str, str]] = MappingProxyType({
        "uniquemember": "uniqueMember",
        "displayname": "displayName",
        "distinguishedname": "distinguishedName",
        "objectclass": "objectClass",
        "memberof": "memberOf",
        "seealsodescription": "seeAlsoDescription",
        "acl": "aci",
    })

    ATTRIBUTE_ALIASES: ClassVar[t.StrSequenceMapping] = MappingProxyType({
        "cn": ("commonName",),
        "sn": ("surname",),
        "givenName": ("gn",),
        "mail": ("rfc822Mailbox", "emailAddress"),
        "telephoneNumber": ("phone",),
        "uid": ("userid", "username"),
    })

    INVALID_SUBSTR_RULES: ClassVar[t.OptionalStrMapping] = MappingProxyType({
        "caseIgnoreMatch": "caseIgnoreSubstringsMatch",
        "distinguishedNameMatch": None,
        "caseIgnoreOrderingMatch": None,
        "numericStringMatch": "numericStringSubstringsMatch",
    })

    MATCHING_RULE_TO_RFC: ClassVar[Mapping[str, str]] = MappingProxyType({
        "distinguishedNAMEMatch": "distinguishedNameMatch",
        "DistinguishedNameMatch": "distinguishedNameMatch",
        "caseIgnoreSubstringMatch": "caseIgnoreSubstringsMatch",
        "CaseIgnoreMatch": "caseIgnoreMatch",
        "CaseExactMatch": "caseExactMatch",
    })

    CATEGORY_OBJECTCLASSES: ClassVar[t.FrozensetMapping] = MappingProxyType({
        "users": frozenset(["person", "inetOrgPerson", "organizationalPerson"]),
        "hierarchy": frozenset([
            "organizationalUnit",
            "organization",
            "domain",
            "country",
            "locality",
        ]),
        "groups": frozenset(["groupOfNames", "groupOfUniqueNames"]),
    })

    HIERARCHY_PRIORITY_OBJECTCLASSES: ClassVar[frozenset[str]] = frozenset([
        "organizationalUnit",
        "organization",
        "domain",
    ])

    CATEGORIZATION_ACL_ATTRIBUTES: ClassVar[frozenset[str]] = frozenset(["aci"])

    CATEGORIZATION_PRIORITY: ClassVar[Sequence[str]] = (
        "schema",
        "acl",
        "users",
        "hierarchy",
        "groups",
        "rejected",
    )

    _SETTINGS_RDN: ClassVar[str] = "cn=settings"

    DN_DETECTION_PATTERNS: ClassVar[tuple[Sequence[str], ...]] = (
        (_SETTINGS_RDN, "cn=schema"),
        (_SETTINGS_RDN, "cn=directory"),
        (_SETTINGS_RDN, "cn=ds"),
    )

    KEYWORD_PATTERNS: ClassVar[Sequence[str]] = ("pwd", "password")

    DETECTION_PATTERN: ClassVar[str] = "(?i)(ds-sync-|ds-pwp-|ds-cfg-|root dns)"

    DETECTION_OID_PATTERN: ClassVar[str] = DETECTION_PATTERN

    DETECTION_WEIGHT: ClassVar[int] = 14

    DETECTION_ATTRIBUTE_PREFIXES: ClassVar[frozenset[str]] = frozenset([
        "ds-",
        "ds-sync",
        "ds-pwp",
        "ds-cfg",
    ])

    DETECTION_ATTRIBUTES: ClassVar[frozenset[str]] = frozenset([
        "ds-sync-hist",
        "ds-sync-state",
        "ds-pwp-account-disabled",
        "ds-cfg-backend-id",
        "ds-privilege-name",
        "entryUUID",
    ])

    DETECTION_OBJECTCLASS_NAMES: ClassVar[frozenset[str]] = frozenset([
        "ds-root-dse",
        "ds-root-dn-user",
        "ds-unbound-id-settings",
        "ds-cfg-backend",
    ])

    DETECTION_DN_MARKERS: ClassVar[frozenset[str]] = frozenset([
        _SETTINGS_RDN,
        "cn=tasks",
        "cn=monitor",
    ])

    SERVER_TYPE: ClassVar[str] = FlextLdifConstantsEnums.ServerTypes.OUD

    PRIORITY: ClassVar[int] = 10

    DEFAULT_PORT: ClassVar[int] = 1389

    OUD_ACL_ATTRIBUTES: ClassVar[Sequence[str]] = ("ds-privilege-name",)

    PARSED_ACL_KEY_MAP: ClassVar[Mapping[str, str]] = MappingProxyType({
        "targattrfilters": FlextLdifConstantsBase.ACL_TARGETATTR_FILTERS,
        "targetcontrol": FlextLdifConstantsBase.ACL_TARGET_CONTROL,
        "extop": FlextLdifConstantsBase.ACL_EXTOP,
        "ip": FlextLdifConstantsBase.ACL_BIND_IP_FILTER,
        "dns": FlextLdifConstantsBase.ACL_TARGETSCOPE,
        "dayofweek": FlextLdifConstantsBase.ACL_NUMBERING,
        "timeofday": FlextLdifConstantsBase.ACL_BINDMODE,
        "authmethod": FlextLdifConstantsBase.ACL_SOURCE_PERMISSIONS,
        "ssf": FlextLdifConstantsBase.ACL_SSFS,
    })

    ACL_KEY_MAP: ClassVar[Mapping[str, str]] = MappingProxyType({
        "extop": FlextLdifConstantsBase.ACL_EXTOP,
        "ip": FlextLdifConstantsBase.ACL_BIND_IP_FILTER,
        "bind_ip": FlextLdifConstantsBase.ACL_BIND_IP_FILTER,
        "dns": FlextLdifConstantsBase.ACL_BIND_DNS,
        "bind_dns": FlextLdifConstantsBase.ACL_BIND_DNS,
        "dayofweek": FlextLdifConstantsBase.ACL_BIND_DAYOFWEEK,
        "bind_dayofweek": FlextLdifConstantsBase.ACL_BIND_DAYOFWEEK,
        "timeofday": FlextLdifConstantsBase.ACL_BIND_TIMEOFDAY,
        "bind_timeofday": FlextLdifConstantsBase.ACL_BIND_TIMEOFDAY,
        "authmethod": FlextLdifConstantsBase.ACL_AUTHMETHOD,
        "ssf": FlextLdifConstantsBase.ACL_SSF,
        "targetcontrol": "targetcontrol",
        "targetscope": "targetscope",
        "targattrfilters": FlextLdifConstantsBase.ACL_TARGETATTR_FILTERS,
    })


__all__: list[str] = ["FlextLdifConstantsServersOud"]
