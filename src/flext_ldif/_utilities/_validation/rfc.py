"""RFC validation helpers for LDIF.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING, cast

from flext_core import u

from flext_ldif import t

if TYPE_CHECKING:
    from typing import ClassVar


class FlextLdifUtilitiesValidationRfc:
    """RFC validation helpers."""

    _RFC2849_ATTRIBUTE_VALUE_ADAPTER: ClassVar[
        u.type_adapter[t.Ldif.Rfc2849AttributeValue]
    ] = u.type_adapter(
        cast("type[t.Ldif.Rfc2849AttributeValue]", t.Ldif.Rfc2849AttributeValue)
    )
    _RFC4512_DESCRIPTOR_ADAPTER: ClassVar[u.type_adapter[t.Ldif.Rfc4512Descriptor]] = (
        u.type_adapter(cast("type[t.Ldif.Rfc4512Descriptor]", t.Ldif.Rfc4512Descriptor))
    )
    _RFC4514_DN_COMPONENT_ADAPTER: ClassVar[
        u.type_adapter[t.Ldif.Rfc4514DnComponent]
    ] = u.type_adapter(
        cast("type[t.Ldif.Rfc4514DnComponent]", t.Ldif.Rfc4514DnComponent)
    )

    @classmethod
    def is_valid_rfc2849_attribute_value(cls, value: str) -> bool:
        """Validate one RFC 2849 attribute value.

        Returns:
            Whether the value satisfies the RFC 2849 grammar.

        """
        return u.validate_value(cls._RFC2849_ATTRIBUTE_VALUE_ADAPTER, value).success

    @classmethod
    def is_valid_rfc4512_descriptor(cls, value: str) -> bool:
        """Validate one RFC 4512 descriptor.

        Returns:
            Whether the value satisfies the RFC 4512 grammar.

        """
        return u.validate_value(cls._RFC4512_DESCRIPTOR_ADAPTER, value).success

    @classmethod
    def is_valid_rfc4514_dn_component(cls, attribute_name: str, value: str) -> bool:
        """Validate one RFC 4514 DN component.

        Returns:
            Whether the attribute/value pair satisfies the RFC 4514 grammar.

        """
        return u.validate_value(
            cls._RFC4514_DN_COMPONENT_ADAPTER,
            f"{attribute_name}={value}",
        ).success


__all__: list[str] = ["FlextLdifUtilitiesValidationRfc"]
