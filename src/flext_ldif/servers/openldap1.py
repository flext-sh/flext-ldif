"""OpenLDAP 1.x Legacy Servers - Complete Implementation.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import re
from collections.abc import MutableSequence
from typing import TYPE_CHECKING, ClassVar, override

import flext_ldif
from flext_ldif import c, p, t
from flext_ldif.servers import FlextLdifServersOpenldap1Entry, FlextLdifServersRfc
from flext_ldif.servers._rfc import (
    FlextLdifConstantsServersRfc,
    FlextLdifServersRfcAcl,
    FlextLdifServersRfcSchema,
)

if TYPE_CHECKING:
    from collections.abc import Callable


class FlextLdifServersOpenldap1(FlextLdifServersRfc):
    """OpenLDAP 1.x Legacy Servers - Complete Implementation."""

    class Constants(FlextLdifConstantsServersRfc):
        """Standardized constants for OpenLDAP 1.x server."""

        SERVER_TYPE: ClassVar[str] = c.Ldif.ServerTypes.OPENLDAP1
        PRIORITY: ClassVar[int] = 10
        DEFAULT_PORT: ClassVar[int] = c.LDAP_PORT
        DEFAULT_SSL_PORT: ClassVar[int] = c.LDAPS_PORT
        DEFAULT_PAGE_SIZE: ClassVar[int] = 1000
        CANONICAL_NAME: ClassVar[str] = c.Ldif.ServerTypes.OPENLDAP1
        ALIASES: ClassVar[frozenset[str]] = frozenset({
            c.Ldif.ServerTypes.OPENLDAP1,
            *(
                alias
                for alias, server_type in c.Ldif.SERVER_TYPE_ALIASES.items()
                if server_type == c.Ldif.ServerTypes.OPENLDAP1
            ),
        })
        CAN_NORMALIZE_FROM: ClassVar[frozenset[str]] = frozenset({
            c.Ldif.ServerTypes.OPENLDAP1,
        })
        CAN_DENORMALIZE_TO: ClassVar[frozenset[str]] = frozenset({
            c.Ldif.ServerTypes.OPENLDAP1,
            c.Ldif.ServerTypes.RFC,
        })
        ACL_ATTRIBUTE_NAME: ClassVar[str] = "access"
        ACL_PERMISSION_AUTH: ClassVar[str] = "auth"
        SUPPORTED_PERMISSIONS: ClassVar[frozenset[str]] = (
            FlextLdifConstantsServersRfc.SUPPORTED_PERMISSIONS
            | frozenset([ACL_PERMISSION_AUTH])
        )
        OPENLDAP_1_ATTRIBUTES: ClassVar[frozenset[str]] = frozenset([
            "attributetype",
            c.Ldif.DictKeys.OBJECTCLASS.lower(),
            "access",
            "rootdn",
            "rootpw",
            "suffix",
        ])
        DETECTION_OID_PATTERN: ClassVar[str] = "1\\.3\\.6\\.1\\.4\\.1\\.4203\\."
        OBJECTCLASS_KEYWORD: ClassVar[str] = "objectclass"
        DETECTION_PATTERN: ClassVar[str] = "\\b(attributetype|objectclass|access)\\b"
        DETECTION_ATTRIBUTES: ClassVar[frozenset[str]] = frozenset([
            "attributetype",
            "objectclass",
            "access",
            "rootdn",
            "rootpw",
            "suffix",
        ])
        DETECTION_WEIGHT: ClassVar[int] = 6
        DETECTION_ATTRIBUTE_PREFIXES: ClassVar[frozenset[str]] = frozenset([
            "attributetype",
            "objectclass",
            "access",
            "rootdn",
        ])
        DETECTION_OBJECTCLASS_NAMES: ClassVar[frozenset[str]] = frozenset([
            "top",
            "domain",
            "organizationalunit",
            "person",
            "groupofnames",
        ])
        DETECTION_DN_MARKERS: ClassVar[frozenset[str]] = frozenset(["dc=", "ou="])
        ACL_TARGET_DN_PREFIX: ClassVar[str] = "dn="
        ACL_TARGET_ATTRS_PREFIX: ClassVar[str] = "attrs="
        SCHEMA_OPENLDAP1_ATTRIBUTE_PATTERN: ClassVar[str] = "^\\s*attributetype\\s+"
        SCHEMA_OPENLDAP1_ATTRIBUTE_RE: ClassVar[t.Ldif.RegexPattern] = re.compile(
            SCHEMA_OPENLDAP1_ATTRIBUTE_PATTERN,
            re.IGNORECASE,
        )
        SCHEMA_OPENLDAP1_OBJECTCLASS_PATTERN: ClassVar[str] = "^\\s*objectclass\\s+"
        SCHEMA_OPENLDAP1_OBJECTCLASS_RE: ClassVar[t.Ldif.RegexPattern] = re.compile(
            SCHEMA_OPENLDAP1_OBJECTCLASS_PATTERN,
            re.IGNORECASE,
        )
        ACL_BY_PATTERN: ClassVar[str] = "by\\s+([^\\s]+)\\s+([^\\s]+)"
        ACL_BY_RE: ClassVar[t.Ldif.RegexPattern] = re.compile(
            ACL_BY_PATTERN,
            re.IGNORECASE,
        )
        ACL_ACCESS_TO_PATTERN: ClassVar[str] = "^\\s*access\\s+to\\s+"
        ACL_ACCESS_TO_RE: ClassVar[t.Ldif.RegexPattern] = re.compile(
            ACL_ACCESS_TO_PATTERN,
            re.IGNORECASE,
        )
        ACL_TO_BY_PATTERN: ClassVar[str] = "^to\\s+(.+?)\\s+by\\s+"
        ACL_TO_BY_RE: ClassVar[t.Ldif.RegexPattern] = re.compile(
            ACL_TO_BY_PATTERN,
            re.IGNORECASE,
        )
        ACL_SUBJECT_TYPE_USERDN: ClassVar[str] = "userdn"
        ACL_OPS_SEPARATOR: ClassVar[str] = ","

    class Schema(FlextLdifServersRfcSchema):
        """OpenLDAP 1.x schema server."""

        @staticmethod
        def _has_olc_marker(*texts: str | None) -> bool:
            """Return whether any inspected text carries the olc marker.

            Args:
                *texts: Texts to inspect; None entries are skipped.

            Returns:
                True when at least one text contains "olc" case-insensitively.

            """
            return any("olc" in text.lower() for text in texts if text)

        @classmethod
        def _accepts_openldap1_definition(
            cls,
            definition: str | p.Ldif.SchemaAttribute | p.Ldif.SchemaObjectClass,
            definition_re: t.Ldif.RegexPattern,
        ) -> bool:
            """Match one definition against OpenLDAP 1.x shape, rejecting olc.

            Args:
                definition: Raw definition string or parsed schema element.
                definition_re: Pattern the raw string form must match.

            Returns:
                True when the definition fits the OpenLDAP 1.x dialect.

            """
            if isinstance(definition, str):
                if not definition_re.match(definition):
                    return False
                return not cls._has_olc_marker(definition)
            return not cls._has_olc_marker(definition.oid, definition.name)

        @staticmethod
        def _parse_stripped_openldap1_definition[T: p.Ldif.SchemaElement](
            definition: str,
            prefix_re: t.Ldif.RegexPattern,
            parse: Callable[[str], p.Result[T]],
        ) -> p.Result[T]:
            """Strip the OpenLDAP 1.x prefix, parse, and stamp server metadata.

            Args:
                definition: Raw definition string including the dialect prefix.
                prefix_re: Pattern matching the dialect prefix to strip.
                parse: Parser callable invoked on the stripped definition.

            Returns:
                Typed result carrying the parsed element with server metadata.

            """
            stripped = prefix_re.sub("", definition).strip()
            metadata = flext_ldif.u.Ldif.server_metadata_for(
                FlextLdifServersOpenldap1.Constants.SERVER_TYPE,
            )
            return parse(stripped).map(
                lambda parsed: parsed.model_copy(update={"metadata": metadata}),
            )

        @override
        def can_handle_attribute(
            self,
            attr_definition: str | p.Ldif.SchemaAttribute,
        ) -> bool:
            """Check whether this is an OpenLDAP 1.x attribute definition.

            Args:
                attr_definition: Raw attribute definition or parsed model.

            Returns:
                True when the attribute fits the OpenLDAP 1.x dialect.

            """
            return self._accepts_openldap1_definition(
                attr_definition,
                FlextLdifServersOpenldap1.Constants.SCHEMA_OPENLDAP1_ATTRIBUTE_RE,
            )

        @override
        def can_handle_objectclass(
            self,
            oc_definition: str | p.Ldif.SchemaObjectClass,
        ) -> bool:
            """Check whether this is an OpenLDAP 1.x objectClass definition.

            Args:
                oc_definition: Raw objectClass definition or parsed model.

            Returns:
                True when the objectClass fits the OpenLDAP 1.x dialect.

            """
            return self._accepts_openldap1_definition(
                oc_definition,
                FlextLdifServersOpenldap1.Constants.SCHEMA_OPENLDAP1_OBJECTCLASS_RE,
            )

        @override
        def _parse_attribute(
            self,
            attr_definition: str,
        ) -> p.Result[p.Ldif.SchemaAttribute]:
            """Parse an attribute definition, stripping the OpenLDAP 1.x prefix.

            Args:
                attr_definition: Raw attribute definition string.

            Returns:
                Typed result carrying the parsed attribute with OpenLDAP 1.x
                metadata.

            """
            return self._parse_stripped_openldap1_definition(
                attr_definition,
                FlextLdifServersOpenldap1.Constants.SCHEMA_OPENLDAP1_ATTRIBUTE_RE,
                super()._parse_attribute,
            )

        @override
        def _parse_objectclass(
            self,
            oc_definition: str,
        ) -> p.Result[p.Ldif.SchemaObjectClass]:
            """Parse an objectClass definition, stamping OpenLDAP 1.x metadata.

            Args:
                oc_definition: Raw objectClass definition string.

            Returns:
                Typed result carrying the parsed objectClass with OpenLDAP 1.x
                metadata.

            """
            return self._parse_stripped_openldap1_definition(
                oc_definition,
                FlextLdifServersOpenldap1.Constants.SCHEMA_OPENLDAP1_OBJECTCLASS_RE,
                super()._parse_objectclass,
            )

        @override
        def _write_attribute(self, attr_data: p.Ldif.SchemaAttribute) -> p.Result[str]:
            """Write attribute data to the OpenLDAP 1.x string format.

            Args:
                attr_data: Canonical attribute model to serialize.

            Returns:
                Typed result carrying the serialized attribute string.

            """
            try:
                return self._write_openldap1_attribute(attr_data)
            except c.Ldif.EXC_LDIF_PARSE as e:
                return flext_ldif.r[str].fail_op("OpenLDAP 1.x attribute write", e)

        @override
        def _write_objectclass(
            self,
            oc_data: p.Ldif.SchemaObjectClass,
        ) -> p.Result[str]:
            """Write objectClass data to the OpenLDAP 1.x string format.

            Args:
                oc_data: Canonical objectClass model to serialize.

            Returns:
                Typed result carrying the serialized objectClass string.

            """
            try:
                return self._write_openldap1_objectclass(oc_data)
            except c.Ldif.EXC_LDIF_PARSE as e:
                return flext_ldif.r[str].fail_op("OpenLDAP 1.x objectClass write", e)

        @staticmethod
        def _write_openldap1_attribute(
            attr_data: p.Ldif.SchemaAttribute,
        ) -> p.Result[str]:
            """Write one OpenLDAP 1.x attribute definition.

            Args:
                attr_data: Canonical attribute model to serialize.

            Returns:
                Typed result carrying the ``attributetype`` definition string.

            """
            attr_str = f"attributetype ( {attr_data.oid}"
            if attr_data.name:
                attr_str += f" NAME '{attr_data.name}'"
            if attr_data.desc:
                attr_str += f" DESC '{attr_data.desc}'"
            if attr_data.syntax:
                attr_str += f" SYNTAX {attr_data.syntax}"
            if attr_data.equality:
                attr_str += f" EQUALITY {attr_data.equality}"
            if attr_data.single_value or False:
                attr_str += " SINGLE-VALUE"
            attr_str += " )"
            return flext_ldif.r[str].ok(attr_str)

        @staticmethod
        def _write_openldap1_objectclass(
            oc_data: p.Ldif.SchemaObjectClass,
        ) -> p.Result[str]:
            """Write one OpenLDAP 1.x objectClass definition.

            Args:
                oc_data: Canonical objectClass model to serialize.

            Returns:
                Typed result carrying the ``objectclass`` definition string.

            """
            kind = oc_data.kind or "STRUCTURAL"
            must: MutableSequence[str] = (
                list(oc_data.must) if oc_data.must is not None else []
            )
            may: MutableSequence[str] = (
                list(oc_data.may) if oc_data.may is not None else []
            )
            oc_str = f"objectclass ( {oc_data.oid}"
            if oc_data.name:
                oc_str += f" NAME '{oc_data.name}'"
            if oc_data.desc:
                oc_str += f" DESC '{oc_data.desc}'"
            if oc_data.sup:
                oc_str += f" SUP {oc_data.sup}"
            oc_str += f" {kind}"
            if must:
                must_attrs = " $ ".join(list(must))
                oc_str += f" MUST ( {must_attrs} )"
            if may:
                may_attrs = " $ ".join(list(may))
                oc_str += f" MAY ( {may_attrs} )"
            oc_str += " )"
            return flext_ldif.r[str].ok(oc_str)

    class Acl(FlextLdifServersRfcAcl):
        """OpenLDAP 1.x ACL server (nested)."""

        @override
        def can_handle_acl(self, acl_line: str | p.Ldif.Acl) -> bool:
            """Check whether this is an OpenLDAP 1.x ACL line.

            Args:
                acl_line: Raw ACL string or parsed ACL model.

            Returns:
                True when the line starts with an ``access to`` clause.

            """
            normalized = self._normalize_acl_line(acl_line)
            if not normalized:
                return False
            return bool(
                FlextLdifServersOpenldap1.Constants.ACL_ACCESS_TO_RE.match(normalized),
            )

        @override
        def _parse_acl(self, acl_line: str) -> p.Result[p.Ldif.Acl]:
            """Parse an OpenLDAP 1.x ACL definition.

            Args:
                acl_line: Raw ACL line in the OpenLDAP 1.x dialect.

            Returns:
                Typed result carrying the parsed ACL model.

            """
            try:
                return self._parse_openldap1_acl(acl_line)
            except c.Ldif.EXC_LDIF_PARSE as e:
                return flext_ldif.r[p.Ldif.Acl].fail_op("OpenLDAP 1.x ACL parsing", e)

        @override
        def _write_acl(self, acl_data: p.Ldif.Acl) -> p.Result[str]:
            """Write ACL data to the OpenLDAP 1.x string format.

            Args:
                acl_data: Canonical ACL model to serialize.

            Returns:
                Typed result carrying the serialized ACL string.

            """
            try:
                return self._write_openldap1_acl(acl_data)
            except c.Ldif.EXC_LDIF_PARSE as e:
                return flext_ldif.r[str].fail_op("OpenLDAP 1.x ACL write", e)

        def _parse_openldap1_acl(self, acl_line: str) -> p.Result[p.Ldif.Acl]:
            """Parse OpenLDAP 1.x ACL content into the canonical model.

            Args:
                acl_line: Raw ACL line in the OpenLDAP 1.x dialect.

            Returns:
                Typed result carrying the parsed ACL model, or a failure when
                the mandatory ``to`` clause is missing.

            """
            acl_content = self._strip_openldap1_acl_prefix(acl_line)
            to_match = FlextLdifServersOpenldap1.Constants.ACL_TO_BY_RE.match(
                acl_content,
            )
            if not to_match:
                return flext_ldif.r[p.Ldif.Acl].fail(
                    "Invalid OpenLDAP 1.x ACL format: missing 'to' clause",
                )
            what = to_match.group(1).strip()
            by_matches = list(
                FlextLdifServersOpenldap1.Constants.ACL_BY_RE.finditer(acl_content),
            )
            first_who = by_matches[0].group(1) if by_matches else "*"
            first_access = by_matches[0].group(2).lower() if by_matches else "none"
            target_dn, target_attrs = self._parse_openldap1_target(what)
            # mro-wgwh.5 (agent: kimi-coder) — model_construct bypass removed: plain
            # mapping validated by the ServerMetadata boundary.
            acl = flext_ldif.m.Ldif.Acl.model_validate({
                "name": FlextLdifServersOpenldap1.Constants.ACL_ATTRIBUTE_NAME,
                "target": flext_ldif.m.Ldif.AclTarget.model_validate({
                    "target_dn": target_dn,
                    "attributes": target_attrs,
                }),
                "subject": flext_ldif.m.Ldif.AclSubject(
                    subject_type=self._openldap1_subject_type(first_who),
                    subject_value=first_who,
                ),
                "permissions": self._openldap1_permissions(first_access),
                "metadata": flext_ldif.m.Ldif.ServerMetadata.model_validate(
                    flext_ldif.u.Ldif.server_metadata_for(
                        server_type=self._get_server_type(),
                        extensions={"original_format": acl_line},
                    ),
                ),
                "raw_acl": acl_line,
            })
            return flext_ldif.r[p.Ldif.Acl].ok(acl)

        @staticmethod
        def _strip_openldap1_acl_prefix(acl_line: str) -> str:
            """Remove the OpenLDAP 1.x ACL attribute prefix.

            Args:
                acl_line: Raw ACL line possibly starting with the prefix.

            Returns:
                The ACL content with any leading ``access`` prefix stripped.

            """
            if acl_line.lower().startswith(
                FlextLdifServersOpenldap1.Constants.ACL_ATTRIBUTE_NAME,
            ):
                return acl_line[
                    len(FlextLdifServersOpenldap1.Constants.ACL_ATTRIBUTE_NAME) :
                ].strip()
            return acl_line

        @staticmethod
        def _parse_openldap1_target(
            what: str,
        ) -> tuple[str, str] | tuple[str, MutableSequence[str]]:
            """Parse the OpenLDAP 1.x target DN and attribute list.

            Args:
                what: Target clause following the ``to`` keyword.

            Returns:
                Tuple of the target DN and the targeted attribute list.

            """
            target_dn = ""
            target_attrs: MutableSequence[str] = []
            dn_prefix = FlextLdifServersOpenldap1.Constants.ACL_TARGET_DN_PREFIX
            attrs_prefix = FlextLdifServersOpenldap1.Constants.ACL_TARGET_ATTRS_PREFIX
            if what.lower().startswith(dn_prefix):
                target_dn = what[len(dn_prefix) :].strip().strip('"')
            elif what.lower().startswith(attrs_prefix):
                attrs_str = what[len(attrs_prefix) :].strip()
                target_attrs = [
                    a.strip()
                    for a in attrs_str.split(
                        FlextLdifServersOpenldap1.Constants.ACL_OPS_SEPARATOR,
                    )
                ]
            return (target_dn, target_attrs)

        @staticmethod
        def _openldap1_permissions(first_access: str) -> p.Ldif.AclPermissions:
            """Build permissions from the first OpenLDAP 1.x access token.

            Args:
                first_access: Lowercased access token from the first ``by`` clause.

            Returns:
                Validated ACL permissions derived from the token.

            """
            read_perm = FlextLdifConstantsServersRfc.PERMISSION_READ
            write_perm = FlextLdifConstantsServersRfc.PERMISSION_WRITE
            auth_perm = FlextLdifServersOpenldap1.Constants.ACL_PERMISSION_AUTH
            return flext_ldif.m.Ldif.AclPermissions(
                read=read_perm in first_access or write_perm in first_access,
                write=write_perm in first_access,
                add=write_perm in first_access,
                delete=write_perm in first_access,
                search=read_perm in first_access or auth_perm in first_access,
                compare=read_perm in first_access or auth_perm in first_access,
            )

        @staticmethod
        def _openldap1_subject_type(first_who: str) -> c.Ldif.AclSubjectType:
            """Resolve the subject type from an OpenLDAP 1.x who token.

            Args:
                first_who: Who token from the first ``by`` clause.

            Returns:
                The matching ACL subject type; USER as the fallback.

            """
            first_who_lower = first_who.lower().strip()
            if first_who_lower == "self":
                return c.Ldif.AclSubjectType.SELF
            if first_who_lower in {"*", "all"}:
                return c.Ldif.AclSubjectType.ALL
            if first_who_lower == "anonymous":
                return c.Ldif.AclSubjectType.ANONYMOUS
            if first_who_lower == "authenticated":
                return c.Ldif.AclSubjectType.AUTHENTICATED
            return c.Ldif.AclSubjectType.USER

        @staticmethod
        def _write_openldap1_acl(acl_data: p.Ldif.Acl) -> p.Result[str]:
            """Write OpenLDAP 1.x ACL content.

            Args:
                acl_data: Canonical ACL model to serialize.

            Returns:
                Typed result carrying the original raw ACL when recorded,
                otherwise the reconstructed ``access to`` string.

            """
            if acl_data.raw_acl:
                return flext_ldif.r[str].ok(acl_data.raw_acl)
            what = acl_data.target.target_dn if acl_data.target else "*"
            who = acl_data.subject.subject_value if acl_data.subject else "*"
            acl_str = f"access to {what} by {who}"
            if acl_data.permissions:
                perms: MutableSequence[str] = []
                if acl_data.permissions.read:
                    perms.append(FlextLdifServersOpenldap1.Constants.PERMISSION_READ)
                if acl_data.permissions.write:
                    perms.append(FlextLdifServersOpenldap1.Constants.PERMISSION_WRITE)
                if perms:
                    acl_str += f" {','.join(perms)}"
            return flext_ldif.r[str].ok(acl_str)

    class Entry(FlextLdifServersOpenldap1Entry):
        """OpenLDAP 1.x entry server (nested)."""


__all__: list[str] = ["FlextLdifServersOpenldap1"]
