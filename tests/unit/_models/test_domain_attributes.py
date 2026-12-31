"""Behavioral contract of the LDIF Attributes specialization (FLEXT ADR-043).

``Attributes`` inherits the common read interface of ``m.AttributeMap`` and
keeps the mutable LDIF operations, ``attribute_metadata``, ``metadata`` and the
LDAP serialization in the domain.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from tests import m, p, tm


class TestsFlextLdifDomainAttributes:
    """Observable contract of ``m.Ldif.Attributes``."""

    @staticmethod
    def test_attributes_specializes_the_flext_attribute_map() -> None:
        """The LDIF container is an AttributeMap with the inherited readers."""
        attrs = m.Ldif.Attributes(attributes={"dc": ["example"], "cn": ["Alpha"]})
        tm.that(isinstance(attrs, m.AttributeMap), truth=True)
        tm.that(attrs.get("dc"), eq=["example"])
        tm.that(attrs.get("absent"), eq=[])
        tm.that(attrs.get("absent", ["fallback"]), eq=["fallback"])
        tm.that(attrs.has_attribute("dc"), truth=True)
        tm.that(attrs.has_attribute("absent"), eq=False)
        tm.that(set(attrs.keys()), eq={"dc", "cn"})
        tm.that(dict(attrs.items()), eq={"dc": ["example"], "cn": ["Alpha"]})
        tm.that(
            {tuple(value) for value in attrs.values()},
            eq={("Alpha",), ("example",)},
        )

    @staticmethod
    def test_attribute_items_view_tracks_mutation() -> None:
        """The public items view stays live while an explicit list is a snapshot."""
        attrs = m.Ldif.Attributes(attributes={"dc": ["example"]})
        port: p.Ldif.Attributes = attrs
        items = port.items()
        snapshot = list(items)

        attrs["cn"] = ["Alpha"]

        tm.that(dict(items), eq={"dc": ["example"], "cn": ["Alpha"]})
        tm.that(snapshot, eq=[("dc", ["example"])])

    @staticmethod
    def test_mutation_and_ldif_metadata_remain_in_the_domain() -> None:
        """LDIF mutation, metadata and protocol conformance are preserved."""
        attrs = m.Ldif.Attributes(
            attributes={"dc": ["example"]},
            attribute_metadata={"dc": {"category": "structural"}},
        )
        attrs["cn"] = ["Alpha"]
        attrs.add_attribute("sn", ["Alpha"])
        tm.that(attrs["cn"], eq=["Alpha"])
        tm.that("sn" in attrs, truth=True)
        tm.that(len(attrs), eq=3)
        tm.that(attrs.attribute_metadata["dc"], eq={"category": "structural"})
        attrs.remove_attribute("sn")
        tm.that(attrs.has_attribute("sn"), eq=False)
        tm.that(sorted(attrs.iter_attributes()), eq=["cn", "dc"])
        tm.that(isinstance(attrs, p.Ldif.Attributes), truth=True)
        tm.that(
            sorted(attrs.model_dump()),
            eq=["attribute_metadata", "attributes", "metadata"],
        )
