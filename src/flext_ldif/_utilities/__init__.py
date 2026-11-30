# AUTO-GENERATED FILE — Regenerate with: make check
"""Flext Ldif. Utilities package.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_core.lazy import install_lazy_exports

if TYPE_CHECKING:
    from flext_ldif._utilities.acl import FlextLdifUtilitiesACL
    from flext_ldif._utilities.attribute import FlextLdifUtilitiesAttribute
    from flext_ldif._utilities.collection_ldif import FlextLdifUtilitiesCollectionLdif
    from flext_ldif._utilities.dispatch import FlextLdifUtilitiesDispatch
    from flext_ldif._utilities.dn import FlextLdifUtilitiesDN
    from flext_ldif._utilities.entry import FlextLdifUtilitiesEntry
    from flext_ldif._utilities.events import FlextLdifUtilitiesEvents
    from flext_ldif._utilities.flext_ldif_servers_oud_utilities import (
        FlextLdifUtilitiesServersOud,
    )
    from flext_ldif._utilities.lazy import FlextLdifUtilitiesLazy
    from flext_ldif._utilities.metadata import FlextLdifUtilitiesMetadata
    from flext_ldif._utilities.object_class import FlextLdifUtilitiesObjectClass
    from flext_ldif._utilities.oid import FlextLdifUtilitiesOID
    from flext_ldif._utilities.parser import FlextLdifUtilitiesParser
    from flext_ldif._utilities.pipeline import FlextLdifUtilitiesPipeline
    from flext_ldif._utilities.schema import FlextLdifUtilitiesSchema
    from flext_ldif._utilities.server import FlextLdifUtilitiesServer
    from flext_ldif._utilities.transformers import FlextLdifUtilitiesTransformers
    from flext_ldif._utilities.validation import FlextLdifUtilitiesValidation
    from flext_ldif._utilities.writer import FlextLdifUtilitiesWriter


__all__: tuple[str, ...] = (
    "FlextLdifUtilitiesACL",
    "FlextLdifUtilitiesAttribute",
    "FlextLdifUtilitiesCollectionLdif",
    "FlextLdifUtilitiesDN",
    "FlextLdifUtilitiesDispatch",
    "FlextLdifUtilitiesEntry",
    "FlextLdifUtilitiesEvents",
    "FlextLdifUtilitiesLazy",
    "FlextLdifUtilitiesMetadata",
    "FlextLdifUtilitiesOID",
    "FlextLdifUtilitiesObjectClass",
    "FlextLdifUtilitiesParser",
    "FlextLdifUtilitiesPipeline",
    "FlextLdifUtilitiesSchema",
    "FlextLdifUtilitiesServer",
    "FlextLdifUtilitiesServersOud",
    "FlextLdifUtilitiesTransformers",
    "FlextLdifUtilitiesValidation",
    "FlextLdifUtilitiesWriter",
)

install_lazy_exports(
    __name__,
    globals(),
    {
        "FlextLdifUtilitiesACL": ".acl",
        "FlextLdifUtilitiesAttribute": ".attribute",
        "FlextLdifUtilitiesCollectionLdif": ".collection_ldif",
        "FlextLdifUtilitiesDN": ".dn",
        "FlextLdifUtilitiesDispatch": ".dispatch",
        "FlextLdifUtilitiesEntry": ".entry",
        "FlextLdifUtilitiesEvents": ".events",
        "FlextLdifUtilitiesLazy": ".lazy",
        "FlextLdifUtilitiesMetadata": ".metadata",
        "FlextLdifUtilitiesOID": ".oid",
        "FlextLdifUtilitiesObjectClass": ".object_class",
        "FlextLdifUtilitiesParser": ".parser",
        "FlextLdifUtilitiesPipeline": ".pipeline",
        "FlextLdifUtilitiesSchema": ".schema",
        "FlextLdifUtilitiesServer": ".server",
        "FlextLdifUtilitiesServersOud": ".flext_ldif_servers_oud_utilities",
        "FlextLdifUtilitiesTransformers": ".transformers",
        "FlextLdifUtilitiesValidation": ".validation",
        "FlextLdifUtilitiesWriter": ".writer",
    },
    public_exports=__all__,
    deferred_members=(
        "FlextLdifUtilitiesACL",
        "FlextLdifUtilitiesAttribute",
        "FlextLdifUtilitiesCollectionLdif",
        "FlextLdifUtilitiesDN",
        "FlextLdifUtilitiesDispatch",
        "FlextLdifUtilitiesEntry",
        "FlextLdifUtilitiesEvents",
        "FlextLdifUtilitiesLazy",
        "FlextLdifUtilitiesMetadata",
        "FlextLdifUtilitiesOID",
        "FlextLdifUtilitiesObjectClass",
        "FlextLdifUtilitiesParser",
        "FlextLdifUtilitiesPipeline",
        "FlextLdifUtilitiesSchema",
        "FlextLdifUtilitiesServer",
        "FlextLdifUtilitiesServersOud",
        "FlextLdifUtilitiesTransformers",
        "FlextLdifUtilitiesValidation",
        "FlextLdifUtilitiesWriter",
    ),
)
