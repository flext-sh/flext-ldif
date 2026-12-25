"""OpenLDAP 2.x Servers - Complete Implementation.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import re
from collections.abc import MutableSequence
from types import MappingProxyType
from typing import ClassVar, override

import flext_ldif
from flext_ldif import c, p, t, u
from flext_ldif.servers import FlextLdifServersRfc
from flext_ldif.servers._rfc import (
    FlextLdifServersRfcAcl,
    FlextLdifServersRfcConstants,
    FlextLdifServersRfcEntry,
    FlextLdifServersRfcSchema,
)


class FlextLdifServersOpenldap(FlextLdifServersRfc):
    """OpenLDAP 2.x Servers - Complete Implementation."""

    class Constants(FlextLdifServersRfcConstants):
        """Standardized constants for OpenLDAP 2.x server."""

        SERVER_TYPE: ClassVar[str] = "openldap2"
        PRIORITY: ClassVar[int] = 20
        DEFAULT_PORT: ClassVar[int] = c.LDAP_PORT
        DEFAULT_SSL_PORT: ClassVar[int] = c.LDAPS_PORT
        DEFAULT_PAGE_SIZE: ClassVar[int] = 1000
        CANONICAL_NAME: ClassVar[str] = "openldap"
        ALIASES: ClassVar[frozenset[str]] = frozenset(["openldap", "openldap2"])
        CAN_NORMALIZE_FROM: ClassVar[frozenset[str]] = frozenset(["openldap"])
        CAN_DENORMALIZE_TO: ClassVar[frozenset[str]] = frozenset(["openldap", "rfc"])
        ACL_ATTRIBUTE_NAME: ClassVar[str] = "olcAccess"
        DETECTION_PATTERN: ClassVar[str] = "\\b(olc[A-Z][a-zA-Z]+|cn=settings)\\b"
        DETECTION_ATTRIBUTES: ClassVar[frozenset[str]] = frozenset([
            "olcDatabase",
            "olcAccess",
            "olcOverlay",
            "olcModule",
        ])
        DETECTION_WEIGHT: ClassVar[int] = 8
        OPENLDAP_2_ATTRIBUTES: ClassVar[frozenset[str]] = frozenset([
            "olcAccess",
            "olcAttributeTypes",
            "olcObjectClasses",
            "olcDatabase",
            "olcBackend",
            "olcOverlay",
            "olcRootDN",
            "olcRootPW",
            "olcSuffix",
        ])
        OPENLDAP_2_DN_PATTERNS: ClassVar[frozenset[str]] = frozenset([
            "cn=settings",
            "olcDatabase=",
            "olcOverlay=",
        ])
        OPENLDAP_DN_PATTERNS: ClassVar[frozenset[str]] = frozenset([
            "cn=",
            "ou=",
            "dc=",
            "o=",
            "l=",
            "st=",
            "c=",
            "uid=",
        ])
        OLCDATABASE_PREFIX: ClassVar[str] = "olcDatabase="
        OLCOVERLAY_PREFIX: ClassVar[str] = "olcOverlay="
        ACL_SUBJECT_ANONYMOUS: ClassVar[str] = "*"
        ACL_SUBJECT_TYPE_DN: ClassVar[str] = "dn"
        ACL_SUBJECT_TYPE_GROUP: ClassVar[str] = "group"
        OPENLDAP_2_OBJECTCLASSES: ClassVar[frozenset[str]] = frozenset([
            "olcDatabaseConfig",
            "olcBackendConfig",
            "olcOverlayConfig",
            "olcSchemaConfig",
        ])
        OPERATIONAL_ATTRIBUTES: ClassVar[frozenset[str]] = (
            FlextLdifServersRfcConstants.OPERATIONAL_ATTRIBUTES
            | frozenset(["entryUUID", "entryCSN", "contextCSN", "hasSubordinates"])
        )
        SUPPORTED_PERMISSIONS: ClassVar[frozenset[str]] = (
            FlextLdifServersRfcConstants.SUPPORTED_PERMISSIONS | frozenset(["auth"])
        )
        ATTRIBUTE_FIELDS: ClassVar[frozenset[str]] = frozenset(["x_origin", "ordering"])
        OBJECTCLASS_REQUIREMENTS: ClassVar[t.BoolMapping] = MappingProxyType({
            "requires_sup_for_auxiliary": True,
            "allows_multiple_sup": True,
            "requires_explicit_structural": False,
        })
        DETECTION_OID_PATTERN: ClassVar[str] = "1\\.3\\.6\\.1\\.4\\.1\\.4203\\."
        DETECTION_ATTRIBUTE_PREFIXES: ClassVar[frozenset[str]] = frozenset([
            "olc",
            "structuralobjectclass",
        ])
        DETECTION_OBJECTCLASS_NAMES: ClassVar[frozenset[str]] = frozenset([
            "olcglobal",
            "olcdatabaseconfig",
            "olcldapconfig",
            "olcmdbconfig",
            "olcbdbconfig",
        ])
        DETECTION_DN_MARKERS: ClassVar[frozenset[str]] = frozenset([
            "cn=settings",
            "cn=schema",
            "cn=monitor",
        ])
        REQUIRED_CLASSES: ClassVar[frozenset[str]] = frozenset([
            "top",
            "person",
            "organizationalPerson",
            "inetOrgPerson",
        ])
        SCHEMA_OPENLDAP_OLC_PATTERN: ClassVar[str] = "\\bolc[A-Z][a-zA-Z]*\\b"
        SCHEMA_OPENLDAP_OLC_RE: ClassVar[t.Ldif.RegexPattern] = re.compile(
            SCHEMA_OPENLDAP_OLC_PATTERN,
            re.IGNORECASE,
        )
        ACL_BY_PATTERN: ClassVar[str] = "by\\s+([^\\s]+)\\s+([^\\s]+)"
        ACL_BY_RE: ClassVar[t.Ldif.RegexPattern] = re.compile(
            ACL_BY_PATTERN,
            re.IGNORECASE,
        )
        ACL_DEFAULT_NAME: ClassVar[str] = "access"
        ACL_INDEX_PATTERN: ClassVar[str] = "^\\{(\\d+)\\}\\s*(.+)"
        ACL_INDEX_RE: ClassVar[t.Ldif.RegexPattern] = re.compile(ACL_INDEX_PATTERN)
        ACL_TO_BY_PATTERN: ClassVar[str] = "^to\\s+(.+?)\\s+by\\s+"
        ACL_TO_BY_RE: ClassVar[t.Ldif.RegexPattern] = re.compile(
            ACL_TO_BY_PATTERN,
            re.IGNORECASE,
        )
        ACL_ATTRS_PATTERN: ClassVar[str] = (
            "attrs?\\s*=\\s*([^,\\s]+(?:\\s*,\\s*[^,\\s]+)*)"
        )
        ACL_ATTRS_RE: ClassVar[t.Ldif.RegexPattern] = re.compile(
            ACL_ATTRS_PATTERN,
            re.IGNORECASE,
        )
        ACL_INDEX_PREFIX_PATTERN: ClassVar[str] = "^(\\{\\d+\\})?\\s*to\\s+"
        ACL_INDEX_PREFIX_RE: ClassVar[t.Ldif.RegexPattern] = re.compile(
            ACL_INDEX_PREFIX_PATTERN,
            re.IGNORECASE,
        )
        ACL_START_PREFIX: ClassVar[str] = "to"
        ACL_ATTRS_SEPARATOR: ClassVar[str] = ","
        ACL_PREFIX_TO: ClassVar[str] = "to "
        ACL_PREFIX_BY: ClassVar[str] = "by "
        ACL_WILDCARD_TARGET: ClassVar[str] = "*"
        ACL_DEFAULT_ACCESS: ClassVar[str] = "none"
        ACL_OLCACCESS_PREFIX: ClassVar[str] = "olcAccess:"
        ACL_ERROR_MISSING_TO: ClassVar[str] = (
            "Invalid OpenLDAP ACL format: missing 'to' clause"
        )

    class Schema(FlextLdifServersRfcSchema):
        """OpenLDAP 2.x schema server."""

        @override
        def can_handle_attribute(
            self,
            attr_definition: str | p.Ldif.SchemaAttribute,
        ) -> bool:
            """Check whether this is an OpenLDAP 2.x attribute definition.

            Args:
                attr_definition: Raw attribute definition or parsed model.

            Returns:
                True when the definition carries ``olc`` markers or matches the
                RFC attribute shape.

            """
            if isinstance(attr_definition, str):
                attr_definition_str = attr_definition
                if not attr_definition or not attr_definition.strip():
                    return False
                if FlextLdifServersOpenldap.Constants.SCHEMA_OPENLDAP_OLC_RE.search(
                    attr_definition_str,
                ):
                    return True
                return super().can_handle_attribute(attr_definition_str)
            oid_raw = getattr(attr_definition, "oid", None)
            if isinstance(
                oid_raw,
                str,
            ) and FlextLdifServersOpenldap.Constants.SCHEMA_OPENLDAP_OLC_RE.search(
                oid_raw,
            ):
                return True
            return super().can_handle_attribute(attr_definition)

        @override
        def can_handle_objectclass(
            self,
            oc_definition: str | p.Ldif.SchemaObjectClass,
        ) -> bool:
            """Check whether this is an OpenLDAP 2.x objectClass definition.

            Args:
                oc_definition: Raw objectClass definition or parsed model.

            Returns:
                True when the definition carries ``olc`` markers or matches the
                RFC objectClass shape.

            """
            if isinstance(oc_definition, str):
                oc_definition_str = oc_definition
                if FlextLdifServersOpenldap.Constants.SCHEMA_OPENLDAP_OLC_RE.search(
                    oc_definition_str,
                ):
                    return True
                return super().can_handle_objectclass(oc_definition_str)
            oid_raw = getattr(oc_definition, "oid", None)
            if isinstance(
                oid_raw,
                str,
            ) and FlextLdifServersOpenldap.Constants.SCHEMA_OPENLDAP_OLC_RE.search(
                oid_raw,
            ):
                return True
            return super().can_handle_objectclass(oc_definition)

        @override
        def _transform_attribute_for_write(
            self,
            attr_data: p.Ldif.SchemaAttribute,
        ) -> p.Ldif.SchemaAttribute:
            """Transform an attribute before writing.

            Args:
                attr_data: Canonical attribute model pending write.

            Returns:
                The transformed attribute model.

            """
            return super()._transform_attribute_for_write(attr_data)

        @override
        def _transform_objectclass_for_write(
            self,
            oc_data: p.Ldif.SchemaObjectClass,
        ) -> p.Ldif.SchemaObjectClass:
            """Transform an objectClass before writing.

            Args:
                oc_data: Canonical objectClass model pending write.

            Returns:
                The transformed objectClass model.

            """
            return super()._transform_objectclass_for_write(oc_data)

    class Acl(FlextLdifServersRfcAcl):
        """OpenLDAP 2.x ACL server (nested)."""

        @override
        def can_handle_acl(self, acl_line: str | p.Ldif.Acl) -> bool:
            """Check whether this is an OpenLDAP 2.x ACL line.

            Args:
                acl_line: Raw ACL string or parsed ACL model.

            Returns:
                True when the content carries the ``to`` clause or an
                ``olcAccess``-style prefix.

            """
            normalized = self._normalize_acl_line(acl_line)
            if not normalized:
                return False
            acl_content = normalized
            olc_prefix = FlextLdifServersOpenldap.Constants.ACL_OLCACCESS_PREFIX
            if normalized.startswith(olc_prefix):
                acl_content = normalized[len(olc_prefix) :].strip()
            return bool(
                FlextLdifServersOpenldap.Constants.ACL_INDEX_PREFIX_RE.match(
                    acl_content,
                ),
            ) or acl_content.startswith(
                FlextLdifServersOpenldap.Constants.ACL_START_PREFIX
                + f"{FlextLdifServersOpenldap.Constants.ACL_ATTRIBUTE_NAME}:",
            )

        def _build_openldap_acl_model(
            self,
            what: str,
            attributes: MutableSequence[str],
            subject_value: str,
            access: str,
            acl_line: str,
        ) -> p.Ldif.Acl:
            """Build an OpenLDAP Acl model from parsed components.

            Args:
                what: Target clause of the ACL.
                attributes: Attribute names targeted by the ACL.
                subject_value: Who token from the first ``by`` clause.
                access: Access token from the first ``by`` clause.
                acl_line: Original raw ACL line recorded as metadata.

            Returns:
                The validated ACL model.

            """
            return flext_ldif.m.Ldif.Acl(
                name=FlextLdifServersOpenldap.Constants.ACL_DEFAULT_NAME,
                target=flext_ldif.m.Ldif.AclTarget.model_validate({
                    "target_dn": what,
                    "attributes": attributes,
                }),
                subject=flext_ldif.m.Ldif.AclSubject(
                    subject_type=c.Ldif.AclSubjectType.ALL,
                    subject_value=subject_value,
                ),
                permissions=flext_ldif.m.Ldif.AclPermissions(
                    read="read" in access,
                    write="write" in access,
                    add="write" in access,
                    delete="write" in access,
                    search="read" in access,
                    compare="read" in access,
                ),
                metadata=flext_ldif.m.Ldif.ServerMetadata.model_validate(
                    u.Ldif.server_metadata_for(
                        self._get_server_type(),
                        extensions={"original_format": acl_line},
                    ),
                ),
                raw_acl=acl_line,
            )

        @override
        def _parse_acl(self, acl_line: str) -> p.Result[p.Ldif.Acl]:
            """Parse an OpenLDAP 2.x ACL definition.

            Args:
                acl_line: Raw ACL line in the OpenLDAP 2.x dialect.

            Returns:
                Typed result carrying the parsed ACL model.

            """
            try:
                return self._parse_openldap_acl(acl_line)
            except c.Ldif.EXC_LDIF_PARSE as e:
                return flext_ldif.r[p.Ldif.Acl].fail_op("OpenLDAP 2.x ACL parsing", e)

        def _parse_openldap_acl(self, acl_line: str) -> p.Result[p.Ldif.Acl]:
            """Parse OpenLDAP 2.x ACL content.

            Args:
                acl_line: Raw ACL line without the attribute prefix.

            Returns:
                Typed result carrying the parsed ACL model, or a failure when
                the mandatory ``to`` clause is missing.

            """
            acl_content = self._strip_acl_prefix_and_index(acl_line)
            what, attributes = self._parse_what_clause(acl_content)
            if what is None:
                return flext_ldif.r[p.Ldif.Acl].fail(
                    "OpenLDAP 2.x ACL has no 'to <what> by <who> <access>' "
                    f"clause: {acl_line!r}",
                )
            subject_value, access = self._parse_by_clauses(acl_content)
            acl = self._build_openldap_acl_model(
                what,
                attributes,
                subject_value,
                access,
                acl_line,
            )
            return flext_ldif.r[p.Ldif.Acl].ok(acl)

        @staticmethod
        def _parse_by_clauses(acl_content: str) -> tuple[str, str]:
            """Parse the ``by <who> <access>`` clauses of an ACL line.

            Args:
                acl_content: ACL content following the ``to`` clause.

            Returns:
                Pair of the subject value and the access token, falling back
                to the anonymous wildcard and ``none`` when no clause matches.

            """
            by_matches = list(
                FlextLdifServersOpenldap.Constants.ACL_BY_RE.finditer(acl_content),
            )
            subject_value = (
                by_matches[0].group(1)
                if by_matches
                else FlextLdifServersOpenldap.Constants.ACL_SUBJECT_ANONYMOUS
            )
            access = (
                by_matches[0].group(2)
                if by_matches
                else FlextLdifServersOpenldap.Constants.ACL_DEFAULT_ACCESS
            )
            return (subject_value, access)

        @staticmethod
        def _parse_what_clause(
            acl_content: str,
        ) -> tuple[str | None, MutableSequence[str]]:
            """Parse the ``to <what>`` clause and extract targeted attributes.

            Args:
                acl_content: ACL content including the ``to`` clause.

            Returns:
                Tuple of the target clause and its attribute list; the target
                is None when the clause is absent or malformed.

            """
            to_match = FlextLdifServersOpenldap.Constants.ACL_TO_BY_RE.match(
                acl_content,
            )
            if not to_match:
                return (None, [])
            what = to_match.group(1).strip()
            attributes: MutableSequence[str] = []
            attrs_match = FlextLdifServersOpenldap.Constants.ACL_ATTRS_RE.search(what)
            if attrs_match:
                attr_string = attrs_match.group(1)
                attributes = [
                    attr.strip()
                    for attr in attr_string.split(
                        FlextLdifServersOpenldap.Constants.ACL_ATTRS_SEPARATOR,
                    )
                ]
            return (what, attributes)

        @staticmethod
        def _strip_acl_prefix_and_index(acl_line: str) -> str:
            """Remove the olcAccess prefix and ``{n}`` index from an ACL line.

            Args:
                acl_line: Raw ACL line possibly prefixed and indexed.

            Returns:
                The bare ACL content.

            """
            acl_content = acl_line
            if acl_line.startswith(
                f"{FlextLdifServersOpenldap.Constants.ACL_ATTRIBUTE_NAME}:",
            ):
                acl_content = acl_line[
                    len(FlextLdifServersOpenldap.Constants.ACL_ATTRIBUTE_NAME + ":") :
                ].strip()
            index_match = FlextLdifServersOpenldap.Constants.ACL_INDEX_RE.match(
                acl_content,
            )
            if index_match:
                acl_content = index_match.group(2)
            return acl_content

        @override
        def _write_acl(self, acl_data: p.Ldif.Acl) -> p.Result[str]:
            """Write ACL data to the OpenLDAP 2.x string format.

            Args:
                acl_data: Canonical ACL model to serialize.

            Returns:
                Typed result carrying the serialized ACL string.

            """
            try:
                return self._write_openldap_acl(acl_data)
            except c.Ldif.EXC_LDIF_PARSE as e:
                return flext_ldif.r[str].fail_op("OpenLDAP 2.x ACL write", e)

        @staticmethod
        def _write_openldap_acl(acl_data: p.Ldif.Acl) -> p.Result[str]:
            """Write OpenLDAP 2.x ACL content.

            Args:
                acl_data: Canonical ACL model to serialize.

            Returns:
                Typed result carrying the original raw ACL when recorded,
                otherwise the reconstructed ``to ... by ...`` string.

            """
            if acl_data.raw_acl:
                return flext_ldif.r[str].ok(acl_data.raw_acl)
            constants = FlextLdifServersOpenldap.Constants
            what = (
                acl_data.target.target_dn
                if acl_data.target
                else constants.ACL_WILDCARD_TARGET
            )
            who = (
                acl_data.subject.subject_value
                if acl_data.subject
                else constants.ACL_WILDCARD_TARGET
            )
            acl_parts = [f"{constants.ACL_PREFIX_TO}{what}"]
            acl_parts.append(f"{constants.ACL_PREFIX_BY}{who}")
            if acl_data.permissions:
                perms: MutableSequence[str] = []
                if acl_data.permissions.read:
                    perms.append("read")
                if acl_data.permissions.write:
                    perms.append("write")
                if perms:
                    acl_parts.append(",".join(perms))
            acl_str = " ".join(acl_parts)
            return flext_ldif.r[str].ok(acl_str)

    class Entry(FlextLdifServersRfcEntry):
        """OpenLDAP 2.x entry server (nested)."""

        @override
        def can_handle(
            self,
            entry_dn: str,
            attributes: t.MutableStrSequenceMapping,
        ) -> bool:
            """Check whether this server should handle the entry.

            Args:
                entry_dn: DN of the candidate entry.
                attributes: Entry attributes keyed by attribute name.

            Returns:
                True when the DN or attributes carry OpenLDAP config markers.

            """
            if not entry_dn:
                return False
            is_config_dn = any(
                marker in entry_dn.lower()
                for marker in FlextLdifServersOpenldap.Constants.DETECTION_DN_MARKERS
            )
            has_olc_attrs = any(attr.startswith("olc") for attr in attributes)
            object_classes_raw = attributes.get(c.Ldif.DictKeys.OBJECTCLASS, [])
            object_classes_list: MutableSequence[str] = list(object_classes_raw)
            has_olc_classes = any(
                oc in FlextLdifServersOpenldap.Constants.OPENLDAP_2_OBJECTCLASSES
                for oc in object_classes_list
            )
            return is_config_dn or has_olc_attrs or has_olc_classes

        @staticmethod
        def _dn_case_rules() -> t.JsonDict:
            """Return DN case rules for OpenLDAP.

            Returns:
                Mapping preserving DN case with no normalization target.

            """
            normalize_to: str | None = None
            return {"preserve_case": True, "normalize_to": normalize_to}

        def _inject_validation_rules(self, entry: p.Ldif.Entry) -> p.Ldif.Entry:
            """Inject OpenLDAP-specific validation rules into Entry metadata.

            Args:
                entry: Entry receiving the validation-rule metadata.

            Returns:
                The entry with the injected validation rules.

            """
            server_type = FlextLdifServersOpenldap.Constants.CANONICAL_NAME
            validation_rules: t.JsonDict = {
                **u.Ldif.validation_rule_flags(server_type).model_dump(),
                "encoding_rules": {
                    "default_encoding": "utf-8",
                    "allowed_encodings": ["utf-8", "latin-1", "iso-8859-1", "ascii"],
                },
                "dn_case_rules": self._dn_case_rules(),
                "acl_format_rules": {
                    "format": "olcAccess",
                    "attribute_name": "olcAccess",
                    "requires_target": True,
                    "requires_subject": True,
                },
                "track_deletions": True,
                "track_modifications": True,
                "track_conversions": True,
            }
            if entry.metadata is None:
                entry = entry.model_copy(
                    update={"metadata": u.Ldif.server_metadata_for("openldap")},
                )
            if entry.metadata is None:
                return entry
            # mro-wgwh.5 (agent: kimi-coder) — DynamicMetadata removed: canonical JSON
            # dump.
            validation_rules_str = u.Ldif.dump_json_payload(validation_rules)
            entry.metadata.extensions["validation_rules"] = validation_rules_str
            acl_format_rules = validation_rules["acl_format_rules"]
            acl_format_payload: t.JsonDict | None = (
                {
                    key: u.normalize_to_json_value(value)
                    for key, value in acl_format_rules.items()
                }
                if isinstance(acl_format_rules, dict)
                else None
            )
            acl_format_str = u.Ldif.dump_json_payload(acl_format_payload)
            self.logger.debug(
                "Injected OpenLDAP validation rules into Entry metadata",
                entry_dn=str(entry.dn) if entry.dn else "",
                requires_objectclass=bool(validation_rules["requires_objectclass"]),
                server_type=server_type,
                requires_naming_attr=bool(validation_rules["requires_naming_attr"]),
                requires_binary_option=bool(validation_rules["requires_binary_option"]),
                acl_format=acl_format_str,
            )
            return entry


__all__: list[str] = ["FlextLdifServersOpenldap"]
