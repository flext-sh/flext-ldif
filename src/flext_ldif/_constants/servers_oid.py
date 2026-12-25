"""Oracle Internet Directory (OID) server-profile constants.

ENFORCE-079 part module: declarations live in the
_constants package; the server constants classes compose them via MRO.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import re
from enum import StrEnum
from types import MappingProxyType
from typing import TYPE_CHECKING

from flext_ldif._constants import (
    FlextLdifConstantsBase,
    FlextLdifConstantsEnums,
    FlextLdifConstantsServersRfcBase,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from typing import ClassVar


if TYPE_CHECKING:
    from flext_ldif import t


class FlextLdifConstantsServersOidBase:
    """Oracle Internet Directory (OID) server-profile constants."""

    ORCLACI: ClassVar[str] = "orclaci"

    ORCLENTRYLEVELACI: ClassVar[str] = "orclentrylevelaci"

    ORCL_CONTAINER_LEVEL_ACL: ClassVar[str] = "orclContainerLevelACL"

    OID_ACL_ATTRIBUTES: ClassVar[Sequence[str]] = (
        ORCLACI,
        ORCLENTRYLEVELACI,
        ORCL_CONTAINER_LEVEL_ACL,
    )

    ACL_ATTRIBUTE_NAME: ClassVar[str] = ORCLACI

    MATCHING_RULE_TO_RFC: ClassVar[Mapping[str, str]] = MappingProxyType({
        "caseIgnoreSubStringsMatch": "caseIgnoreSubstringsMatch",
        "accessDirectiveMatch": "caseIgnoreMatch",
        "distinguishedNAMEMatch": "distinguishedNameMatch",
        "DistinguishedNameMatch": "distinguishedNameMatch",
        "caseIgnoreSubstringMatch": "caseIgnoreSubstringsMatch",
        "CaseIgnoreMatch": "caseIgnoreMatch",
        "CaseExactMatch": "caseExactMatch",
    })

    MATCHING_RULE_RFC_TO_OID: ClassVar[Mapping[str, str]] = MappingProxyType({
        "caseIgnoreSubstringsMatch": "caseIgnoreSubStringsMatch",
    })

    SYNTAX_OID_TO_RFC: ClassVar[Mapping[str, str]] = MappingProxyType({
        "1.3.6.1.4.1.1466.115.121.1.1": "1.3.6.1.4.1.1466.115.121.1.15",
    })

    ATTR_NAME_CASE_MAP: ClassVar[Mapping[str, str]] = MappingProxyType({
        "middlename": "middleName",
    })

    OPERATIONAL_ATTRIBUTES: ClassVar[frozenset[str]] = (
        FlextLdifConstantsServersRfcBase.OPERATIONAL_ATTRIBUTES
        | frozenset([
            "orclguid",
            "orclobjectguid",
            "orclentryid",
            "orclaccount",
            "pwdChangedTime",
            "pwdHistory",
            "pwdFailureTime",
        ])
    )

    DETECTION_ATTRIBUTE_PREFIXES: ClassVar[frozenset[str]] = frozenset([
        "orcl",
        "orclguid",
    ])

    DETECTION_OBJECTCLASS_NAMES: ClassVar[frozenset[str]] = frozenset([
        "orcldirectory",
        "orcldomain",
        "orcldirectoryserverconfig",
        "orclcontainer",
    ])

    DETECTION_DN_MARKERS: ClassVar[frozenset[str]] = frozenset([
        "cn=orcl",
        "cn=subscriptions",
        "cn=oracle context",
    ])

    ACL_ENTRY_EXTENSION_KEYS: ClassVar[frozenset[str]] = frozenset([
        FlextLdifConstantsBase.ACL_BINDMODE,
        FlextLdifConstantsBase.ACL_DENY_GROUP_OVERRIDE,
    ])
    """Parsed orclaci extensions that an OID entry carries in its own metadata."""

    SCHEMA_FILTERABLE_FIELDS: ClassVar[frozenset[str]] = frozenset([
        "attributetypes",
        "objectclasses",
        "matchingrules",
        "ldapsyntaxes",
    ])

    SCHEMA_DN_SERVER: ClassVar[str] = "cn=subschemasubentry"

    BOOLEAN_ATTRIBUTES: ClassVar[frozenset[str]] = (
        FlextLdifConstantsBase.OID_BOOLEAN_ATTRIBUTES
    )

    ATTRIBUTE_FIELDS: ClassVar[frozenset[str]] = frozenset(["usage", "x_origin"])

    OBJECTCLASS_REQUIREMENTS: ClassVar[t.BoolMapping] = MappingProxyType({
        "requires_sup_for_auxiliary": True,
        "allows_multiple_sup": True,
        "requires_explicit_structural": False,
    })

    CANONICAL_NAME: ClassVar[str] = FlextLdifConstantsEnums.ServerTypes.OID

    ALIASES: ClassVar[frozenset[str]] = frozenset({
        FlextLdifConstantsEnums.ServerTypes.OID,
        *(
            alias
            for alias, server_type in (
                FlextLdifConstantsEnums.SERVER_TYPE_ALIASES.items()
            )
            if server_type == FlextLdifConstantsEnums.ServerTypes.OID
        ),
    })

    CAN_NORMALIZE_FROM: ClassVar[frozenset[str]] = frozenset({
        FlextLdifConstantsEnums.ServerTypes.OID,
    })

    CAN_DENORMALIZE_TO: ClassVar[frozenset[str]] = frozenset({
        FlextLdifConstantsEnums.ServerTypes.OID,
        FlextLdifConstantsEnums.ServerTypes.RFC,
    })

    DETECTION_PATTERN: ClassVar[str] = "2\\.16\\.840\\.1\\.113894\\.|orcl"

    DETECTION_OID_PATTERN: ClassVar[str] = "2\\.16\\.840\\.1\\.113894\\.|orcl"

    DETECTION_ATTRIBUTES: ClassVar[frozenset[str]] = frozenset([
        "orclOID",
        "orclGUID",
        "orclPassword",
        "orclaci",
        "orclentrylevelaci",
        "orcldaslov",
    ])

    DETECTION_WEIGHT: ClassVar[int] = 12

    OID_SPECIFIC_RIGHTS: ClassVar[str] = "oid_specific_rights"

    RFC_NORMALIZED: ClassVar[str] = "rfc_normalized"

    ORIGINAL_OID_PERMS: ClassVar[str] = "original_oid_perms"

    OID_ACL_SOURCE_TARGET: ClassVar[str] = "acl_source_target"

    CATEGORIZATION_PRIORITY: ClassVar[Sequence[str]] = (
        FlextLdifConstantsEnums.Category.ACL,
        FlextLdifConstantsEnums.Category.USERS,
        FlextLdifConstantsEnums.Category.HIERARCHY,
        FlextLdifConstantsEnums.Category.GROUPS,
    )

    CATEGORY_OBJECTCLASSES: ClassVar[t.FrozensetMapping] = MappingProxyType({
        FlextLdifConstantsEnums.Category.USERS: frozenset({
            "person",
            "inetOrgPerson",
            "orclUser",
            "orclUserV2",
        }),
        FlextLdifConstantsEnums.Category.HIERARCHY: frozenset({
            "organizationalUnit",
            "organization",
            "domain",
            "country",
            "locality",
            "orclContainer",
            "orclContainerOC",
            "orclContext",
            "orclApplicationEntity",
            "orclConfigSet",
            "orclDASAttrCategory",
            "orclDASOperationURL",
            "orclDASConfigPublicGroup",
        }),
        FlextLdifConstantsEnums.Category.GROUPS: frozenset({
            "groupOfNames",
            "groupOfUniqueNames",
            "orclGroup",
            "orclPrivilegeGroup",
        }),
    })

    HIERARCHY_PRIORITY_OBJECTCLASSES: ClassVar[frozenset[str]] = frozenset([
        "orclContainer",
        "organizationalUnit",
        "organization",
        "domain",
    ])

    CATEGORIZATION_ACL_ATTRIBUTES: ClassVar[frozenset[str]] = frozenset([
        "aci",
        "orclaci",
        "orclentrylevelaci",
    ])

    CN_ORCL: ClassVar[str] = "cn=orcl"

    OU_ORACLE: ClassVar[str] = "ou=oracle"

    DC_ORACLE: ClassVar[str] = "dc=oracle"

    ACL_SUBJECT_TYPE_USER: ClassVar[str] = FlextLdifConstantsEnums.AclSubjectType.USER

    ACL_SUBJECT_TYPE_GROUP: ClassVar[str] = FlextLdifConstantsEnums.AclSubjectType.GROUP

    ACL_SUBJECT_TYPE_SELF: ClassVar[str] = FlextLdifConstantsEnums.AclSubjectType.SELF

    ACL_SUBJECT_TYPE_ANONYMOUS: ClassVar[str] = (
        FlextLdifConstantsEnums.AclSubjectType.ANONYMOUS
    )

    class OidAclSubjectType(StrEnum):
        """Canonical OID ACL subject-type tokens."""

        SELF = "self"
        ANONYMOUS = "*"
        USER_DN = "user_dn"
        GROUP_DN = "group_dn"
        DN_ATTR = "dn_attr"
        GUID_ATTR = "guid_attr"
        GROUP_ATTR = "group_attr"

    class OidAclSubjectSuffix(StrEnum):
        """Canonical suffix tokens for OID special subject mappings."""

        LDAPURL = "LDAPURL"
        USERDN = "USERDN"
        GROUPDN = "GROUPDN"

    ACL_TARGET_PATTERN: ClassVar[str] = "access to (entry | attr=\\(([^)]+)\\))"

    ACL_FILTER_PATTERN: ClassVar[str] = (
        rf"filter=(\({FlextLdifConstantsBase.LDAP_FILTER_BODY_PATTERN}\))"
    )

    ACL_CONSTRAINT_PATTERN: ClassVar[str] = (
        rf"added_object_constraint=\(({FlextLdifConstantsBase.LDAP_FILTER_BODY_PATTERN})\)"
    )

    ACL_BINDMODE_PATTERN: ClassVar[str] = "(?i)bindmode\\s*=\\s*\\(([^)]+)\\)"

    ACL_DENY_GROUP_OVERRIDE_PATTERN: ClassVar[str] = "DenyGroupOverride"

    ACL_APPEND_TO_ALL_PATTERN: ClassVar[str] = "AppendToAll"

    ACL_BIND_IP_FILTER_PATTERN: ClassVar[str] = "(?i)bindipfilter\\s*=\\s*\\(([^)]+)\\)"

    ACL_CONSTRAIN_TO_ADDED_PATTERN: ClassVar[str] = (
        "(?i)constraintonaddedobject\\s*=\\s*\\(([^)]+)\\)"
    )

    ACL_TARGET_DN_EXTRACT: ClassVar[str] = 'target\\s*=\\s*"([^"]*)"'

    ACL_TARGET_ATTR_OID_EXTRACT: ClassVar[str] = "attr\\s*=\\s*\\(([^)]+)\\)"

    ACL_PERMS_EXTRACT_OID: ClassVar[str] = (
        "\\s\\(([^()]+)\\)"
        "(?:\\s*(?:filter=|added_object | bindmode|Deny | Append"
        "|bindip | constrain|$))"
    )

    ACL_TARGET_DN_EXTRACT_RE: ClassVar[t.Ldif.RegexPattern] = re.compile(
        ACL_TARGET_DN_EXTRACT,
        re.IGNORECASE,
    )

    ACL_TARGET_ATTR_OID_EXTRACT_RE: ClassVar[t.Ldif.RegexPattern] = re.compile(
        ACL_TARGET_ATTR_OID_EXTRACT,
        re.IGNORECASE,
    )

    ACL_PERMS_EXTRACT_OID_RE: ClassVar[t.Ldif.RegexPattern] = re.compile(
        ACL_PERMS_EXTRACT_OID,
        re.IGNORECASE,
    )

    ONE_OID: ClassVar[str] = FlextLdifConstantsBase.OID_TRUE

    ZERO_OID: ClassVar[str] = FlextLdifConstantsBase.OID_FALSE

    RFC_TO_OID: ClassVar[Mapping[str, str]] = FlextLdifConstantsBase.RFC_TO_OID_BOOL

    INVALID_SUBSTR_RULES: ClassVar[t.OptionalStrMapping] = MappingProxyType({
        "caseIgnoreMatch": "caseIgnoreSubstringsMatch",
        "caseExactMatch": "caseExactSubstringsMatch",
        "distinguishedNameMatch": None,
        "integerMatch": None,
        "numericStringMatch": "numericStringSubstringsMatch",
    })

    ACL_ACCESS_TO: ClassVar[str] = "access to"

    ACL_BY: ClassVar[str] = "by"

    ACL_SUBJECT_PATTERNS: ClassVar[Mapping[str, tuple[str | None, str, str]]] = (
        MappingProxyType({
            " by self ": (None, OidAclSubjectType.SELF, "ldap:///self"),
            " by self)": (None, OidAclSubjectType.SELF, "ldap:///self"),
            " by * ": (None, OidAclSubjectType.ANONYMOUS, OidAclSubjectType.ANONYMOUS),
            " by *(": (None, OidAclSubjectType.ANONYMOUS, OidAclSubjectType.ANONYMOUS),
            ' by "': ('by\\s+"([^"]+)"', OidAclSubjectType.USER_DN, "ldap:///{0}"),
            " by group=": (
                'by\\s+group\\s*=\\s*"([^"]+)"',
                OidAclSubjectType.GROUP_DN,
                "ldap:///{0}",
            ),
            " by dnattr=": (
                "by\\s+dnattr\\s*=\\s*\\(([^)]+)\\)",
                OidAclSubjectType.DN_ATTR,
                "{0}#" + OidAclSubjectSuffix.LDAPURL,
            ),
            " by guidattr=": (
                "by\\s+guidattr\\s*=\\s*\\(([^)]+)\\)",
                OidAclSubjectType.GUID_ATTR,
                "{0}#" + OidAclSubjectSuffix.USERDN,
            ),
            " by groupattr=": (
                "by\\s+groupattr\\s*=\\s*\\(([^)]+)\\)",
                OidAclSubjectType.GROUP_ATTR,
                "{0}#" + OidAclSubjectSuffix.GROUPDN,
            ),
        })
    )

    ACL_PERMISSION_MAPPING: ClassVar[t.StrSequenceMapping] = MappingProxyType({
        "all": ("read", "write", "add", "delete", "search", "compare", "proxy"),
        "browse": ("read", "search"),
        "read": ("read",),
        "write": ("write",),
        "add": ("add",),
        "delete": ("delete",),
        "search": ("search",),
        "compare": ("compare",),
        "selfwrite": ("self_write",),
        "proxy": ("proxy",),
        "auth": ("auth",),
        "nowrite": ("no_write",),
        "noadd": ("no_add",),
        "nodelete": ("no_delete",),
        "nobrowse": ("no_browse",),
        "noselfwrite": ("no_self_write",),
    })

    ACL_PERMISSION_NAMES: ClassVar[Mapping[str, str]] = MappingProxyType({
        "read": "read",
        "write": "write",
        "add": "add",
        "delete": "delete",
        "search": "search",
        "compare": "compare",
        "self_write": "selfwrite",
        "proxy": "proxy",
        "browse": "browse",
        "auth": "auth",
        "all": "all",
        "no_write": "nowrite",
        "no_add": "noadd",
        "no_delete": "nodelete",
        "no_browse": "nobrowse",
        "no_self_write": "noselfwrite",
    })

    SUPPORTED_PERMISSIONS: ClassVar[frozenset[str]] = frozenset({
        *FlextLdifConstantsBase.ACL_PERMISSION_KEYS,
        FlextLdifConstantsEnums.RfcAclPermission.NONE,
        "no_write",
        "no_add",
        "no_delete",
        "no_browse",
        "no_self_write",
    })

    ATTRIBUTE_TRANSFORMATION_OID_TO_RFC: ClassVar[Mapping[str, str]] = (
        FlextLdifConstantsBase.ATTRIBUTE_TRANSFORMATION_OID_TO_RFC
    )

    ATTRIBUTE_TRANSFORMATION_RFC_TO_OID: ClassVar[Mapping[str, str]] = (
        FlextLdifConstantsBase.ATTRIBUTE_TRANSFORMATION_RFC_TO_OID
    )

    SERVER_TYPE: ClassVar[str] = FlextLdifConstantsEnums.ServerTypes.OID

    PRIORITY: ClassVar[int] = 10

    MAX_LOG_LINE_LENGTH: ClassVar[int] = 200


__all__: list[str] = ["FlextLdifConstantsServersOidBase"]
