# AUTO-GENERATED FILE — Regenerate with: make check
"""Examples package.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_core.lazy import install_lazy_exports

if TYPE_CHECKING:
    from examples.acl_processing import ExamplesFlextLdifAclProcessing
    from examples.advanced_processing import (
        access_all_utilities,
        basic_batch_processing,
        complete_processing_pipeline,
        parallel_processing,
        use_dn_utilities,
        use_encoding_utilities,
        use_file_utilities,
        use_ldif_utilities,
        use_text_utilities,
        use_time_utilities,
        use_validation_utilities,
    )
    from examples.constants import ExamplesFlextLdifConstants
    from examples.models import ExamplesFlextLdifModels
    from examples.protocols import ExamplesFlextLdifProtocols
    from examples.schema_batches import ExamplesFlextLdifSchemaBatches
    from examples.schema_building import ExamplesFlextLdifSchemaBuilding
    from examples.schema_migration import ExamplesFlextLdifSchemaMigration
    from examples.schema_pipeline import ExamplesFlextLdifSchemaPipeline
    from examples.schema_validation import ExamplesFlextLdifSchemaValidation
    from examples.typings import ExamplesFlextLdifTypes
    from examples.utilities import ExamplesFlextLdifUtilities, u
    from flext_ldif import c, config, d, e, h, ldif, m, main, p, r, s, settings, t, x


_LAZY_IMPORTS: dict[str, str | tuple[str, str]] = {
    "ExamplesFlextLdifAclProcessing": ".acl_processing",
    "ExamplesFlextLdifConstants": ".constants",
    "ExamplesFlextLdifModels": ".models",
    "ExamplesFlextLdifProtocols": ".protocols",
    "ExamplesFlextLdifSchemaBatches": ".schema_batches",
    "ExamplesFlextLdifSchemaBuilding": ".schema_building",
    "ExamplesFlextLdifSchemaMigration": ".schema_migration",
    "ExamplesFlextLdifSchemaPipeline": ".schema_pipeline",
    "ExamplesFlextLdifSchemaValidation": ".schema_validation",
    "ExamplesFlextLdifTypes": ".typings",
    "ExamplesFlextLdifUtilities": ".utilities",
    "access_all_utilities": ".advanced_processing",
    "basic_batch_processing": ".advanced_processing",
    "c": "flext_ldif",
    "complete_processing_pipeline": ".advanced_processing",
    "config": "flext_ldif",
    "d": "flext_ldif",
    "e": "flext_ldif",
    "h": "flext_ldif",
    "ldif": "flext_ldif",
    "m": "flext_ldif",
    "main": "flext_ldif",
    "p": "flext_ldif",
    "parallel_processing": ".advanced_processing",
    "r": "flext_ldif",
    "s": "flext_ldif",
    "settings": "flext_ldif",
    "t": "flext_ldif",
    "u": ".utilities",
    "use_dn_utilities": ".advanced_processing",
    "use_encoding_utilities": ".advanced_processing",
    "use_file_utilities": ".advanced_processing",
    "use_ldif_utilities": ".advanced_processing",
    "use_text_utilities": ".advanced_processing",
    "use_time_utilities": ".advanced_processing",
    "use_validation_utilities": ".advanced_processing",
    "x": "flext_ldif",
}
__all__ = (
    "ExamplesFlextLdifAclProcessing",
    "ExamplesFlextLdifConstants",
    "ExamplesFlextLdifModels",
    "ExamplesFlextLdifProtocols",
    "ExamplesFlextLdifSchemaBatches",
    "ExamplesFlextLdifSchemaBuilding",
    "ExamplesFlextLdifSchemaMigration",
    "ExamplesFlextLdifSchemaPipeline",
    "ExamplesFlextLdifSchemaValidation",
    "ExamplesFlextLdifTypes",
    "ExamplesFlextLdifUtilities",
    "access_all_utilities",
    "basic_batch_processing",
    "c",
    "complete_processing_pipeline",
    "config",
    "d",
    "e",
    "h",
    "ldif",
    "m",
    "main",
    "p",
    "parallel_processing",
    "r",
    "s",
    "settings",
    "t",
    "u",
    "use_dn_utilities",
    "use_encoding_utilities",
    "use_file_utilities",
    "use_ldif_utilities",
    "use_text_utilities",
    "use_time_utilities",
    "use_validation_utilities",
    "x",
)

install_lazy_exports(__name__, globals(), _LAZY_IMPORTS)
