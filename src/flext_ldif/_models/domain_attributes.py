"""Domain models for LDIF attributes.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import (
    ItemsView,
    KeysView,
    MutableMapping,
    MutableSequence,
    ValuesView,
)
from typing import TYPE_CHECKING, Annotated, ClassVar, override

from flext_cli import m

from flext_ldif import c, t

if TYPE_CHECKING:
    from typing import Self


class FlextLdifModelsDomainAttributes:
    """Namespace for LDIF attributes domain models."""

    class Attributes(m.ArbitraryTypesModel, m.AttributeMap[MutableSequence[str]]):
        """LDIF attributes container - simplified dict-like interface.

        Specializes ``m.AttributeMap`` of flext-core (ADR-043): the common
        read interface (``get``, ``has_attribute``, ``items``, ``keys`` and
        ``values``) is inherited from the base; the mutable LDIF operations,
        ``attribute_metadata``, ``metadata``, the DN association and the LDAP
        serialization stay in this domain.
        """

        model_config: ClassVar[t.ConfigDict] = m.ConfigDict(
            validate_assignment=True,
            extra="forbid",
            use_enum_values=True,
        )
        attributes: Annotated[
            t.MutableStrSequenceMapping,
            m.Field(description="Attribute name to values list"),
        ]
        attribute_metadata: Annotated[
            MutableMapping[str, t.MutableAttributeMapping],
            m.Field(
                description="Metadata for each attribute, like category or hidden "
                "status.",
            ),
        ] = m.Field(default_factory=dict[str, t.MutableAttributeMapping])
        metadata: Annotated[
            t.MutableJsonMapping | None,
            m.Field(description="Metadata for preserving ordering and formats"),
        ] = None

        @override
        def get(
            self,
            key: str,
            default: MutableSequence[str] | None = None,
        ) -> MutableSequence[str]:
            """Get attribute values with optional default.

            Args:
                key: Attribute name
                default: Default list if not found
                    (defaults to empty list if not provided)

            Returns:
                List of values or default (empty list if not found and no default)

            """
            value = super().get(key, default)
            return [] if value is None else value

        @override
        def has_attribute(self, key: str) -> bool:
            """Check if attribute exists.

            Args:
                key: Attribute name

            Returns:
                True if attribute exists

            """
            return super().has_attribute(key)

        @override
        def items(self) -> ItemsView[str, MutableSequence[str]]:
            """Get attribute name-values pairs.

            Returns:
                Items view of (name, values) pairs

            """
            return super().items()

        @override
        def keys(self) -> KeysView[str]:
            """Get attribute names.

            Returns:
                The resulting ``KeysView[str]``.

            """
            return super().keys()

        @override
        def values(self) -> ValuesView[MutableSequence[str]]:
            """Get attribute values lists.

            Returns:
                The resulting ``ValuesView[MutableSequence[str]]``.

            """
            return super().values()

        def __getitem__(self, key: str) -> MutableSequence[str]:
            """Get attribute values by name (case-sensitive LDAP).

            Args:
                key: Attribute name

            Returns:
                List of attribute values

            Raises:
                KeyError if attribute not found

            """
            return self.attributes[key]

        def __setitem__(self, key: str, value: MutableSequence[str]) -> None:
            """Set attribute values by name.

            Args:
                key: Attribute name
                value: List of values

            """
            self.attributes[key] = value

        def __len__(self) -> int:
            """Return the number of attributes."""
            return len(self.attributes)

        def __contains__(self, key: str) -> bool:
            """Check if attribute exists.

            Returns:
                The resulting ``bool``.

            """
            return key in self.attributes

        def add_attribute(self, key: str, values: MutableSequence[str]) -> Self:
            """Add or update an attribute with values.

            Args:
                key: Attribute name
                values: List of values

            Returns:
                Self for method chaining

            """
            self.attributes[key] = values
            return self

        def iter_attributes(self) -> MutableSequence[str]:
            """Get list of all attribute names.

            Returns:
                List of attribute names

            """
            return list(self.attributes.keys())

        def remove_attribute(self, key: str) -> Self:
            """Remove an attribute if it exists.

            Args:
                key: Attribute name

            Returns:
                Self for method chaining

            """
            _ = self.attributes.pop(key, None)
            return self

    class AttributeTransformation(m.FrozenModel):
        """Detailed tracking of attribute transformation operations.

        Records complete transformation history for LDIF attribute conversions,
        including original values, target values, transformation type, and reasoning.
        Essential for audit trails and troubleshooting server migrations.

        Attributes:
            original_name: Original attribute name from source server
            target_name: Transformed attribute name for target server (None if removed)
            original_values: List of original attribute values
            target_values: List of transformed values (None if removed)
            transformation_type: Type of transformation applied
            reason: Human-readable explanation of why transformation was needed

        Example:
            transform = AttributeTransformation(
                original_name="orclaci",
                target_name="aci",
                original_values=["(objectClass=*)(version 3.0...)"],
                target_values=["(objectClass=*)(version 3.0...)"],
                transformation_type="renamed",
                reason="OID proprietary format → RFC 2256 standard ACL"
            )

        """

        original_name: Annotated[
            str,
            m.Field(..., description="Original attribute name from source server"),
        ]
        target_name: Annotated[
            str | None,
            m.Field(description="Transformed attribute name (None if removed)"),
        ] = None
        original_values: Annotated[
            MutableSequence[str],
            m.Field(description="Original attribute values from source"),
        ]
        target_values: Annotated[
            MutableSequence[str] | None,
            m.Field(description="Transformed values (None if removed)"),
        ] = None
        transformation_type: Annotated[
            c.Ldif.TransformationType,
            m.Field(..., description="Type of transformation applied to the attribute"),
        ]
        reason: Annotated[
            str,
            m.Field(description="Human-readable reason for transformation"),
        ] = ""


__all__: list[str] = ["FlextLdifModelsDomainAttributes"]
