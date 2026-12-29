"""Oracle Internet Directory (OID) server-profile constants and ACL grammar.

The OID profile constants and the OID→OUD ACL conversion declarations live in
this server package, never in the shared ``c.Ldif`` facade (ADR-028 dialect
isolation).

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import re
from enum import StrEnum, unique
from types import MappingProxyType
from typing import TYPE_CHECKING

from flext_ldif._constants import FlextLdifConstantsBase, FlextLdifConstantsEnums
from flext_ldif.servers._rfc import FlextLdifConstantsServersRfc

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from typing import ClassVar

    from flext_ldif import t


class FlextLdifConstantsServersOid(FlextLdifConstantsServersRfc):
    """OID server constants plus the OID→OUD ACL conversion declarations."""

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
        FlextLdifConstantsServersRfc.OPERATIONAL_ATTRIBUTES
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

    OID_ACL_OBJECT_KEYWORDS_RE: ClassVar[t.RegexPattern] = re.compile(
        r"^(?:(?P<dgo>DenyGroupOverride)\s*)?(?:(?P<ata>AppendToAll)\s*)?",
        re.IGNORECASE,
    )
    "Object keywords ``[DenyGroupOverride] [AppendToAll]`` after the filter (OID-A7)."
    OID_ACL_OBJECT_KEYWORD_RE: ClassVar[t.RegexPattern] = re.compile(
        r"\b(DenyGroupOverride|AppendToAll)\b",
        re.IGNORECASE,
    )
    "An object keyword found outside its BNF position (OID-A7 §A.7.1)."
    OID_ATTR_TARGET_RE: ClassVar[t.RegexPattern] = re.compile(
        r"attr\s*(!?=)\s*(?:\(([^)]*)\)|(\*)(?![^\s(]))",
        re.IGNORECASE,
    )
    "``attr=(list)``, ``attr!=(list)`` or ``attr=*`` (OID-A7 §A.7.1 ``<object>``)."

    OID_PREFIX_WILDCARD_RE: ClassVar[t.RegexPattern] = re.compile(
        r"^(?:\.\*|\*)\s*,\s*(?P<base>[^*]+)$",
    )
    "OID strict-subtree expression ``*,<dn>`` (OID-A7 §A.7.1; ``.*,`` in OID-30)."
    OID_REGEX_TREE_RE: ClassVar[t.RegexPattern] = re.compile(
        r"^\.\*(?P<base>[^*,\s][^*]*)$",
    )
    (
        "``.*<dn>`` without a comma: the DN itself and its subtree, as Oracle's own "
        'seeded ACLs write it (``by dn=".*cn=Reports,cn=Products,cn=OracleContext"``).'
    )
    OID_DN_EXPRESSION_RE: ClassVar[t.RegexPattern] = re.compile(
        r'[\[\]{}|^$?()*]|(?<!\\)\+|\\(?![,+"\\<>;=# ]|[0-9A-Fa-f]{2})',
    )
    "A regex construct or non-RFC 4514 escape inside an OID subject DN."
    _OID_SUBJ_MODIFIER: ClassVar[str] = (
        r"(?:\s+(?:added_object_constraint|constraintonaddedobject|bindmode"
        r"|bindipfilter)\s*=\s*"
        rf'(?:\({FlextLdifConstantsBase.LDAP_FILTER_BODY_PATTERN}\)|"[^"]*"))'
    )
    _OID_SUBJ_MODIFIERS: ClassVar[str] = rf"(?:{_OID_SUBJ_MODIFIER})*"
    _OID_SUBJ_PERMS: ClassVar[str] = rf"{_OID_SUBJ_MODIFIERS}\s*\(([^)]*)\)"
    _OID_SUBJ_END: ClassVar[str] = rf"{_OID_SUBJ_MODIFIERS}\s*$"

    OID_SUBJ_SUPERUSER_RE: ClassVar[t.RegexPattern] = re.compile(
        rf"by\s+SuperUser{_OID_SUBJ_PERMS}{_OID_SUBJ_END}",
        re.IGNORECASE,
    )
    "``by SuperUser [modifiers] (perms) [modifiers]`` (OID-A7 §A.7.1)."
    OID_SUBJ_GROUP_RE: ClassVar[t.RegexPattern] = re.compile(
        rf'by\s+group\s*=\s*"([^"]+)"{_OID_SUBJ_PERMS}{_OID_SUBJ_END}',
        re.IGNORECASE,
    )
    '``by group="<dn>" [modifiers] (perms) [modifiers]``.'
    OID_SUBJ_DN_RE: ClassVar[t.RegexPattern] = re.compile(
        rf'by\s+dn\s*=\s*"([^"]+)"{_OID_SUBJ_PERMS}{_OID_SUBJ_END}',
        re.IGNORECASE,
    )
    '``by dn="<regex>" [modifiers] (perms) [modifiers]``.'
    OID_SUBJ_QUOTED_DN_RE: ClassVar[t.RegexPattern] = re.compile(
        rf'by\s+"([^"]+)"{_OID_SUBJ_PERMS}{_OID_SUBJ_END}',
        re.IGNORECASE,
    )
    '``by "<dn>" [modifiers] (perms) [modifiers]``.'
    OID_SUBJ_SELF_RE: ClassVar[t.RegexPattern] = re.compile(
        rf"by\s+self{_OID_SUBJ_PERMS}{_OID_SUBJ_END}",
        re.IGNORECASE,
    )
    "``by self [modifiers] (perms) [modifiers]``."
    OID_SUBJ_ANYONE_RE: ClassVar[t.RegexPattern] = re.compile(
        rf"by\s+\*{_OID_SUBJ_PERMS}{_OID_SUBJ_END}",
        re.IGNORECASE,
    )
    "``by * [modifiers] (perms) [modifiers]``."
    OID_SUBJ_DNATTR_RE: ClassVar[t.RegexPattern] = re.compile(
        rf"by\s+dnattr\s*=\s*\(([^)]*)\){_OID_SUBJ_PERMS}{_OID_SUBJ_END}",
        re.IGNORECASE,
    )
    "``by dnattr=(<attr>) [modifiers] (perms) [modifiers]``."
    OID_SUBJ_GROUPATTR_RE: ClassVar[t.RegexPattern] = re.compile(
        rf"by\s+groupattr\s*=\s*\(([^)]*)\){_OID_SUBJ_PERMS}{_OID_SUBJ_END}",
        re.IGNORECASE,
    )
    "``by groupattr=(<attr>) [modifiers] (perms) [modifiers]``."
    OID_SUBJ_GUIDATTR_RE: ClassVar[t.RegexPattern] = re.compile(
        rf"by\s+guidattr\s*=\s*\(([^)]*)\){_OID_SUBJ_PERMS}{_OID_SUBJ_END}",
        re.IGNORECASE,
    )
    "``by guidattr=(<attr>) [modifiers] (perms) [modifiers]``."
    OID_BY_CLAUSE_RE: ClassVar[t.RegexPattern] = re.compile(
        r"by\s+(?:"
        r'(?:group|dn)\s*=\s*"[^"]+"'
        r'|"[^"]+"'
        r"|SuperUser|self|\*"
        r"|(?:dnattr|groupattr|guidattr)\s*=\s*\([^)]*\)"
        rf"){_OID_SUBJ_MODIFIERS}\s*\([^)]*\){_OID_SUBJ_MODIFIERS}",
        re.IGNORECASE,
    )
    "Each ``by <subject> [modifiers] (perms) [modifiers]`` clause of an OID ACL."
    OID_SUBJ_MODIFIER_RE: ClassVar[t.RegexPattern] = re.compile(
        r"(bindmode|bindipfilter|added_object_constraint|constraintonaddedobject)"
        r"\s*=\s*"
        rf'(?:\(({FlextLdifConstantsBase.LDAP_FILTER_BODY_PATTERN})\)|"([^"]*)")',
        re.IGNORECASE,
    )
    "One by-clause modifier: g1=kind, g2=paren-value, g3=quoted-value."
    OID_ADDED_OBJECT_MODIFIERS: ClassVar[frozenset[str]] = frozenset({
        "added_object_constraint",
        "constraintonaddedobject",
    })
    "Spellings of the added-object constraint modifier (OID-30 §30.1.4.2.4)."
    OID_ATTR_DESCRIPTOR_RE: ClassVar[t.RegexPattern] = re.compile(
        r"^(?:[A-Za-z][A-Za-z0-9-]*|\d+(?:\.\d+)+)(?:;[A-Za-z0-9-]+)*$",
    )
    "One attribute description: name or numeric OID plus options (RFC 4512)."

    OID_SECURITY_GROUP_CLASSES: ClassVar[frozenset[str]] = frozenset({
        "orclacpgroup",
        "orclprivilegegroup",
    })
    "Group classes whose membership OID evaluates for access (OID-30 §30.1.3.4.6)."
    OID_GROUP_CLASSES: ClassVar[frozenset[str]] = frozenset({
        "groupofnames",
        "groupofuniquenames",
        "groupofurls",
        "orclgroup",
        "orcldynamicgroup",
        "orclacpgroup",
        "orclprivilegegroup",
    })
    "Object classes that make an entry a group."
    OID_GROUP_MEMBER_ATTRS: ClassVar[frozenset[str]] = frozenset({
        "member",
        "uniquemember",
    })
    "Static membership attributes of a group entry."
    OID_DYNAMIC_MEMBER_ATTRS: ClassVar[frozenset[str]] = frozenset({
        "labeleduri",
        "memberurl",
    })
    "Attributes that compute group membership dynamically."

    OID_ATTR_OPTION_SEPARATOR: ClassVar[str] = ";"
    "Separator of an attribute description's options (RFC 4512 §2.5)."
    OID_ROOT_DSE_DN: ClassVar[str] = ""
    "DN of the root DSE, whose ``orclACI`` governs the whole DIT (OID-30 §30.3.2)."
    OID_LDAP_FILTER_ITEM_RE: ClassVar[t.RegexPattern] = re.compile(
        r"^(?:[A-Za-z][A-Za-z0-9-]*|\d+(?:\.\d+)+)(?:;[A-Za-z0-9-]+)*"
        r"(?:(?:~=|>=|<=)(?:[^()*\\\x00]|\\[0-9A-Fa-f]{2})*"
        r"|=(?:[^()\\\x00]|\\[0-9A-Fa-f]{2})*)$",
    )
    "One RFC 4515 simple, present or substring filter item, without parentheses."
    OID_LDAP_FILTER_EXTENSIBLE_RE: ClassVar[t.RegexPattern] = re.compile(
        r"^(?:(?:[A-Za-z][A-Za-z0-9-]*|\d+(?:\.\d+)+)(?:;[A-Za-z0-9-]+)*"
        r"(?::dn)?(?::(?:[A-Za-z][A-Za-z0-9-]*|\d+(?:\.\d+)+))?"
        r"|(?::dn)?:(?:[A-Za-z][A-Za-z0-9-]*|\d+(?:\.\d+)+))"
        r":=(?:[^()*\\\x00]|\\[0-9A-Fa-f]{2})*$",
        re.IGNORECASE,
    )
    "One RFC 4515 extensible-match filter item, without parentheses."
    OID_LDAP_FILTER_OPERATORS: ClassVar[frozenset[str]] = frozenset({"&", "|", "!"})
    "RFC 4515 filter composition operators."

    OID_PRIVILEGE_GROUP_CLASSES: ClassVar[frozenset[str]] = frozenset({
        "orclprivilegegroup",
    })
    "Group class whose members a higher group grant lifts a denial for (§30.1.3.4.2)."

    @unique
    class AclLeafKind(StrEnum):
        """OUD bind-rule subject kinds of the conversion (R8)."""

        ANYONE = "anyone"
        ALL = "all"
        SELF = "self"
        USER = "user"
        USER_SUBTREE = "user_subtree"
        USER_TREE = "user_tree"
        GROUP = "group"
        USERATTR = "userattr"
        GROUPATTR = "groupattr"

    @unique
    class AclRule(StrEnum):
        """Conversion rules R1-R9, inherent exceptions E1-E11, Oracle DNs S11."""

        R1 = "R1"
        R2 = "R2"
        R3 = "R3"
        R4A = "R4a"
        R4B = "R4b"
        R4C = "R4c"
        R4D = "R4d"
        R4E = "R4e"
        R5 = "R5"
        R6B = "R6b"
        R7 = "R7"
        R8 = "R8"
        R9 = "R9"
        E2 = "E2"
        E3 = "E3"
        E4 = "E4"
        E6 = "E6"
        E7 = "E7"
        E8 = "E8"
        E11 = "E11"
        ORACLE_INTERNAL = "S11"

    @unique
    class AclEffect(StrEnum):
        """Effect of one OUD permission/bind-rule pair (OUD-9 §9.2.3.4)."""

        ALLOW = "allow"
        DENY = "deny"

    @unique
    class AclScope(StrEnum):
        """OUD targetscope values (OUD-9 §9.2.2.8) and the depth-two region."""

        BASE = "base"
        ONELEVEL = "onelevel"
        SUBORDINATE = "subordinate"
        DEPTH_TWO = "depth2"

    ACL_RIGHT_ADD: ClassVar[str] = "add"
    ACL_RIGHT_BROWSE: ClassVar[str] = "browse"
    ACL_RIGHT_PROXY: ClassVar[str] = "proxy"
    ACL_RIGHT_READ: ClassVar[str] = "read"
    ACL_RIGHT_SEARCH: ClassVar[str] = "search"
    # OUD aci rights in rendering order; statements that differ only in their
    # rights render as one aci listing them in this order.
    OUD_RIGHTS_ORDER: ClassVar[tuple[str, ...]] = (
        "read",
        "search",
        "write",
        "selfwrite",
        "compare",
        "add",
        "delete",
        "proxy",
    )
    ACL_BROWSE_GRANT_ATTRIBUTE: ClassVar[str] = "objectclass"
    "R4e (operator decision, emulate minimum): the attribute browse exposes."
    ACL_BROWSE_GRANT_RIGHTS: ClassVar[tuple[str, ...]] = ("read", "search")
    "R4e: OUD rights on objectClass that make the entry visible (OUD-9 §9.2.3.3)."
    ACL_BROWSE_DENIAL_RIGHTS: ClassVar[tuple[str, ...]] = ("read", "compare")
    "R5: a browse denial removes values and compare (OID-30 Table 30-2)."
    ACL_ENTRYLEVEL_ADD_SCOPE: ClassVar[str] = "onelevel"
    "R4a: entry-level add creates direct children only (OUD-9 §9.2.3.3)."
    ACL_ACP_ADD_SCOPE: ClassVar[str] = "subordinate"
    "R4a: an ACP's add creates entries anywhere below it."
    LDAP_FILTER_ESCAPE_RE: ClassVar[re.Pattern[bytes]] = re.compile(
        rb"\\([0-9A-Fa-f]{2})",
    )
    "RFC 4515 ``\\XX`` escape inside a filter assertion value (E7 evaluation)."

    OUD_ACI_QUOTE: ClassVar[str] = '"'
    "Delimiter of every quoted OUD ACI value; a quoted value cannot carry it."
    OUD_BIND_ALL: ClassVar[str] = "all"
    "``userdn=ldap:///all``: every authenticated session (OUD-9 §9.4.2.1)."
    OUD_BIND_ANYONE: ClassVar[str] = "anyone"
    "``userdn=ldap:///anyone``: every session, anonymous included."
    OUD_BIND_SELF: ClassVar[str] = "self"
    "``userdn=ldap:///self``: the bind DN equals the target entry."
    OUD_USERDN_SUBTREE_URL_SUFFIX: ClassVar[str] = "??sub?(objectclass=*)"
    "R8: LDAP URL suffix of a subtree ``userdn`` (OUD-9 §9.4.2; measured, phase D)."
    OUD_USERATTR_PARENT: ClassVar[str] = "parent[1]."
    "R4a: ``userattr`` read on the parent of the added entry (OUD-9 §9.4.4.9)."
    ACL_OVERRIDE_FILTER_CLASSES_MAX: ClassVar[int] = 3
    "R5: filtered privilege-override group sets one denial is partitioned by."
    OUD_ADD_SELF_ATTR: ClassVar[str] = "entryDN"
    "R4a: OID ``self`` on add is the parent's ``entryDN`` equal to the bind DN."
    OUD_TARGET_SUBTREE_EXCLUSION_PREFIX: ClassVar[str] = "*,"
    "R5: target prefix matching every descendant of a DN (measured, phase D)."
    OUD_TARGET_DEPTH_TWO_PREFIX: ClassVar[str] = "*,*,"
    "R5: target prefix matching descendants two or more levels down."
    OUD_ENTRYDN_ATTR: ClassVar[str] = "entryDN"
    "R5: ``(entryDN=<dn>)`` in targetfilter matches exactly one entry (measured)."
    OUD_TARGETATTR_ALL: ClassVar[str] = "*"
    "OUD targetattr of every attribute (measured: includes operational, phase B)."


__all__: list[str] = ["FlextLdifConstantsServersOid"]
