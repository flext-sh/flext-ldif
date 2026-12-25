"""Oracle Internet Directory (OID) Servers.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, override

import flext_ldif
from flext_ldif import p, t
from flext_ldif.servers import _oid
from flext_ldif.servers._oid import FlextLdifServersOidSchemaNormalize
from flext_ldif.servers._rfc import FlextLdifServersRfcSchema

if TYPE_CHECKING:
    from collections.abc import Callable


class FlextLdifServersOidSchema(
    FlextLdifServersOidSchemaNormalize,
    FlextLdifServersRfcSchema,
):
    """Oracle Internet Directory (OID) schema servers implementation."""

    @staticmethod
    def _add_target_metadata(
        attr_data: p.Ldif.SchemaAttribute,
        target_values: t.MutableOptionalStrMapping,
    ) -> None:
        """Add target metadata to an attribute.

        Args:
            attr_data: Attribute model receiving the metadata extensions.
            target_values: Captured target values to record.

        """
        if not attr_data.metadata:
            return
        if target_values["syntax_oid"]:
            attr_data.metadata.extensions[
                flext_ldif.c.Ldif.SCHEMA_TARGET_SYNTAX_OID
            ] = target_values["syntax_oid"]
        if target_values["name"]:
            attr_data.metadata.extensions[
                flext_ldif.c.Ldif.SCHEMA_TARGET_ATTRIBUTE_NAME
            ] = target_values["name"]
        target_rules: t.JsonDict = {}
        if target_values["equality"]:
            target_rules["equality"] = target_values["equality"]
        if target_values["substr"]:
            target_rules["substr"] = target_values["substr"]
        if target_values["ordering"]:
            target_rules["ordering"] = target_values["ordering"]
        if target_rules:
            # mro-wgwh.5 (agent: kimi-coder) — extensions is a plain mapping now:
            # subscript assignment instead of DynamicMetadata setattr.
            attr_data.metadata.extensions[
                flext_ldif.c.Ldif.SCHEMA_TARGET_MATCHING_RULES
            ] = target_rules
        attr_data.metadata.extensions[
            flext_ldif.c.Ldif.META_TRANSFORMATION_TIMESTAMP
        ] = flext_ldif.u.generate_iso_timestamp()

    @staticmethod
    def _capture_attribute_values(
        attr_data: p.Ldif.SchemaAttribute,
    ) -> t.MutableOptionalStrMapping:
        """Capture attribute values for metadata tracking.

        Args:
            attr_data: Attribute model whose values are captured.

        Returns:
            Mapping of syntax, matching-rule, and name values.

        """
        return {
            "syntax_oid": attr_data.syntax or None,
            "equality": attr_data.equality,
            "substr": attr_data.substr,
            "ordering": attr_data.ordering,
            "name": attr_data.name,
        }

    @staticmethod
    def _guarded_post_parse[T](
        item: T,
        normalize: Callable[[T], T],
        item_kind: str,
    ) -> p.Result[T]:
        """Normalize one parsed schema item, guarding OID hook failures.

        Args:
            item: Parsed schema item to normalize.
            normalize: OID-specific normalization callable.
            item_kind: Item kind used in the typed failure context.

        Returns:
            Typed result carrying the normalized item.

        """
        try:
            return flext_ldif.r[T].ok(normalize(item))
        except flext_ldif.c.Ldif.EXC_LDIF_PARSE as e:
            flext_ldif.u.fetch_logger(__name__).exception(
                f"OID post-parse {item_kind} hook failed",
            )
            return flext_ldif.r[T].fail_op(f"OID post-parse {item_kind} hook", e)

    @staticmethod
    def _guarded_parse[T](
        definition: str,
        parse: Callable[[str], p.Result[T]],
        item_kind: str,
    ) -> p.Result[T]:
        """Run one OID parse step, guarding LDIF parse failures.

        Args:
            definition: Raw schema definition string.
            parse: Parser callable invoked on the definition.
            item_kind: Item kind used in the typed failure context.

        Returns:
            Typed result carrying the parsed item.

        """
        try:
            return parse(definition)
        except flext_ldif.c.Ldif.EXC_LDIF_PARSE as e:
            flext_ldif.u.fetch_logger(__name__).exception(
                f"OID {item_kind} parsing failed",
            )
            return flext_ldif.r[T].fail_op(f"OID {item_kind} parsing", e)

    @override
    def _hook_post_parse_attribute(
        self,
        attr: p.Ldif.SchemaAttribute,
    ) -> p.Result[p.Ldif.SchemaAttribute]:
        """Transform a parsed attribute using OID-specific normalizations.

        Args:
            attr: Parsed attribute model pending normalization.

        Returns:
            Typed result carrying the normalized attribute.

        """
        return self._guarded_post_parse(
            attr,
            self._normalize_oid_attribute,
            "attribute",
        )

    @override
    def _hook_post_parse_objectclass(
        self,
        oc: p.Ldif.SchemaObjectClass,
    ) -> p.Result[p.Ldif.SchemaObjectClass]:
        """Transform a parsed objectClass using OID-specific normalizations.

        Args:
            oc: Parsed objectClass model pending normalization.

        Returns:
            Typed result carrying the normalized objectClass.

        """
        return self._guarded_post_parse(
            oc,
            self._normalize_oid_objectclass,
            "objectclass",
        )

    @override
    def _parse_attribute(
        self,
        attr_definition: str,
    ) -> p.Result[p.Ldif.SchemaAttribute]:
        """Parse an Oracle OID attribute definition (Phase 1: Normalization).

        Args:
            attr_definition: Raw attribute definition string.

        Returns:
            Typed result carrying the parsed attribute model.

        """
        return self._guarded_parse(
            attr_definition,
            self._parse_oid_attribute,
            "attribute",
        )

    def _parse_oid_attribute(
        self,
        attr_definition: str,
    ) -> p.Result[p.Ldif.SchemaAttribute]:
        """Parse an OID attribute and attach OID metadata.

        Args:
            attr_definition: Raw attribute definition string.

        Returns:
            Typed result carrying the attribute with OID metadata.

        """
        result = super()._parse_attribute(attr_definition)
        if not result.success:
            return result
        attr_data = result.value
        target_values = self._capture_attribute_values(attr_data)
        current_metadata = attr_data.metadata
        if current_metadata is None:
            created_metadata = flext_ldif.m.Ldif.ServerMetadata.model_validate(
                self.create_metadata(attr_definition.strip()),
            )
            flext_ldif.u.Ldif.preserve_schema_formatting(
                created_metadata, attr_definition
            )
            current_metadata = created_metadata
        # The RFC parse already validated this metadata and analysed the
        # definition's formatting; only the OID extensions are added here.
        extensions = dict(current_metadata.extensions)
        extensions[flext_ldif.c.Ldif.SCHEMA_ORIGINAL_FORMAT] = attr_definition.strip()
        extensions[flext_ldif.c.Ldif.SCHEMA_ORIGINAL_STRING_COMPLETE] = attr_definition
        extensions[flext_ldif.c.Ldif.SCHEMA_SOURCE_SERVER] = "oid"
        attr_data = attr_data.model_copy(
            update={
                "metadata": current_metadata.model_copy(
                    update={"extensions": extensions},
                ),
            },
        )
        self._add_target_metadata(attr_data, target_values)
        return flext_ldif.r[p.Ldif.SchemaAttribute].ok(attr_data)

    @override
    def _parse_objectclass(
        self,
        oc_definition: str,
    ) -> p.Result[p.Ldif.SchemaObjectClass]:
        """Parse an Oracle OID objectClass definition.

        Args:
            oc_definition: Raw objectClass definition string.

        Returns:
            Typed result carrying the parsed objectClass model.

        """
        return self._guarded_parse(
            oc_definition,
            self._parse_oid_objectclass,
            "objectclass",
        )

    def _parse_oid_objectclass(
        self,
        oc_definition: str,
    ) -> p.Result[p.Ldif.SchemaObjectClass]:
        """Parse an OID objectClass and attach OID metadata.

        Args:
            oc_definition: Raw objectClass definition string.

        Returns:
            Typed result carrying the objectClass with OID metadata.

        """
        result = super()._parse_objectclass(oc_definition)
        if not result.success:
            return result
        oc_data = result.value
        key = flext_ldif.c.Ldif.SCHEMA_ORIGINAL_FORMAT
        if not oc_data.metadata:
            oc_data = oc_data.model_copy(
                update={"metadata": self.create_metadata(oc_definition.strip())},
            )
        current_metadata = oc_data.metadata
        if current_metadata is not None:
            extensions = dict(current_metadata.extensions)
            if not extensions.get(key):
                extensions[key] = oc_definition.strip()
            extensions[flext_ldif.c.Ldif.META_TRANSFORMATION_TIMESTAMP] = (
                flext_ldif.u.generate_iso_timestamp()
            )
            updated_metadata = current_metadata.model_copy(
                update={"extensions": extensions},
            )
            oc_data = oc_data.model_copy(update={"metadata": updated_metadata})
        return flext_ldif.r[p.Ldif.SchemaObjectClass].ok(oc_data)

    @override
    def _transform_attribute_for_write(
        self,
        attr_data: p.Ldif.SchemaAttribute,
    ) -> p.Ldif.SchemaAttribute:
        """Apply OID-specific attribute transformations before writing.

        Args:
            attr_data: Canonical attribute model pending write.

        Returns:
            The transformed attribute model.

        """
        fixed_name = flext_ldif.u.Ldif.normalize_name(attr_data.name) or attr_data.name
        fixed_substr = attr_data.substr
        original_substr = fixed_substr
        fixed_substr = flext_ldif.u.Ldif.replace_invalid_substr_rule(
            fixed_substr,
            _oid.FlextLdifServersOidConstants.INVALID_SUBSTR_RULES,
        )
        if fixed_substr != original_substr:
            flext_ldif.u.fetch_logger(__name__).debug(
                "Replaced invalid SUBSTR rule",
                attribute_name=attr_data.name,
                attribute_oid=attr_data.oid,
                original_substr=original_substr or "",
                replacement_substr=fixed_substr or "",
            )
        is_boolean = flext_ldif.u.Ldif.boolean_attribute(
            fixed_name,
            set(_oid.FlextLdifServersOidConstants.BOOLEAN_ATTRIBUTES),
        )
        if is_boolean:
            flext_ldif.u.fetch_logger(__name__).debug(
                "Identified boolean attribute",
                attribute_name=fixed_name,
                attribute_oid=attr_data.oid,
            )
        return attr_data.model_copy(
            update={"name": fixed_name, "substr": fixed_substr},
        )

    def _oid_matching_rules(
        self,
        attr_copy: p.Ldif.SchemaAttribute,
    ) -> tuple[str | None, str | None, str | None]:
        """Resolve OID-denormalized equality/substr/ordering matching rules.

        Args:
            attr_copy: Deep copy of the attribute holding source metadata.

        Returns:
            Tuple of the denormalized equality, substr, and ordering rules.

        """
        source_rules: t.JsonPayload | None = None
        if attr_copy.metadata and attr_copy.metadata.extensions:
            source_rules = attr_copy.metadata.extensions.get(
                flext_ldif.c.Ldif.SCHEMA_SOURCE_MATCHING_RULES,
            )
        if isinstance(source_rules, Mapping):
            return self._matching_rules_from_source(source_rules, attr_copy)
        oid_equality, oid_substr = flext_ldif.u.Ldif.normalize_matching_rules(
            attr_copy.equality,
            attr_copy.substr,
            replacements=_oid.FlextLdifServersOidConstants.MATCHING_RULE_RFC_TO_OID,
            normalized_substr_values=(
                _oid.FlextLdifServersOidConstants
            ).MATCHING_RULE_RFC_TO_OID,
        )
        oid_ordering = attr_copy.ordering
        if attr_copy.ordering:
            mapped = _oid.FlextLdifServersOidConstants.MATCHING_RULE_RFC_TO_OID.get(
                attr_copy.ordering,
            )
            if mapped:
                oid_ordering = mapped
        return (oid_equality, oid_substr, oid_ordering)

    @staticmethod
    def _matching_rules_from_source(
        source_rules: Mapping[str, t.JsonPayload],
        attr_copy: p.Ldif.SchemaAttribute,
    ) -> tuple[str | None, str | None, str | None]:
        """Resolve matching rules from preserved source matching-rule metadata.

        Args:
            source_rules: Source matching-rule mapping from metadata.
            attr_copy: Attribute copy supplying fallback values.

        Returns:
            Tuple of the source equality, substr, and ordering rules.

        """
        equality_raw = source_rules.get("equality", attr_copy.equality)
        substr_raw = source_rules.get("substr", attr_copy.substr)
        ordering_raw = source_rules.get("ordering", attr_copy.ordering)
        oid_equality = (
            equality_raw if isinstance(equality_raw, str) else attr_copy.equality
        )
        oid_substr = substr_raw if isinstance(substr_raw, str) else attr_copy.substr
        oid_ordering = (
            ordering_raw if isinstance(ordering_raw, str) else attr_copy.ordering
        )
        return (oid_equality, oid_substr, oid_ordering)

    @staticmethod
    def _oid_syntax_value(
        attr_copy: p.Ldif.SchemaAttribute,
    ) -> t.JsonPayload | None:
        """Resolve the OID-denormalized syntax OID for writing.

        Args:
            attr_copy: Attribute copy holding source syntax metadata.

        Returns:
            The source syntax OID when recorded, otherwise the current syntax.

        """
        source_syntax: t.JsonPayload | None = None
        if attr_copy.metadata and attr_copy.metadata.extensions:
            source_syntax = attr_copy.metadata.extensions.get(
                flext_ldif.c.Ldif.SCHEMA_SOURCE_SYNTAX_OID,
            )
        return (
            source_syntax
            if isinstance(source_syntax, str)
            else (attr_copy.syntax or None)
        )

    @staticmethod
    def _oid_write_metadata(
        attr_copy: p.Ldif.SchemaAttribute,
    ) -> p.Ldif.ServerMetadata | None:
        """Strip original-format tracking from metadata before the OID write.

        Args:
            attr_copy: Attribute copy whose metadata is cleaned.

        Returns:
            Metadata without original-format extensions, or None.

        """
        if attr_copy.metadata and attr_copy.metadata.extensions:
            keys_to_remove = {flext_ldif.c.Ldif.SCHEMA_ORIGINAL_FORMAT}
            new_extensions: t.MutableJsonMapping = {
                k: v
                for k, v in attr_copy.metadata.extensions.items()
                if k not in keys_to_remove
            }
            return attr_copy.metadata.model_copy(
                update={"extensions": new_extensions},
            )
        return attr_copy.metadata

    @override
    def _write_attribute(self, attr_data: p.Ldif.SchemaAttribute) -> p.Result[str]:
        """Write an Oracle OID attribute definition (Phase 2: Denormalization).

        Args:
            attr_data: Canonical attribute model pending write.

        Returns:
            Typed result carrying the serialized OID attribute string.

        """
        attr_copy = attr_data.model_copy(deep=True)
        oid_equality, oid_substr, oid_ordering = self._oid_matching_rules(attr_copy)
        attr_copy = attr_copy.model_copy(
            update={
                "equality": oid_equality,
                "substr": oid_substr,
                "ordering": oid_ordering,
                "syntax": self._oid_syntax_value(attr_copy),
                "metadata": self._oid_write_metadata(attr_copy),
            },
        )
        return super()._write_attribute(attr_copy)


__all__: list[str] = ["FlextLdifServersOidSchema"]
