"""Protocol-based LDIF composite type aliases.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import MutableSequence

import flext_ldif


class FlextLdifTypesDomain:
    """Composite LDIF aliases built from canonical protocols."""

    type AclPayload = flext_ldif.FlextLdifProtocols.Ldif.Acl | str
    type EntryPayload = flext_ldif.FlextLdifProtocols.Ldif.Entry | str
    type EntryLike = flext_ldif.FlextLdifProtocols.Ldif.Entry
    type EntrySequence = MutableSequence[flext_ldif.FlextLdifProtocols.Ldif.Entry]
    type EntryOrEntries = flext_ldif.FlextLdifProtocols.Ldif.Entry | EntrySequence
    type SchemaAttributeLike = flext_ldif.FlextLdifProtocols.Ldif.SchemaAttribute
    type SchemaObjectClassLike = flext_ldif.FlextLdifProtocols.Ldif.SchemaObjectClass
    type SchemaItem = SchemaAttributeLike | SchemaObjectClassLike
    type AclLike = flext_ldif.FlextLdifProtocols.Ldif.Acl
    type AclAttributeNames = frozenset[str]
    type AclSequence = MutableSequence[AclLike]
    type ConvertedModel = EntryLike | SchemaItem | AclLike
    type SchemaConversionValue = SchemaItem | str
    type EventType = (
        flext_ldif.FlextLdifProtocols.Ldif.ConversionEvent
        | flext_ldif.FlextLdifProtocols.Ldif.DnEvent
    )
    type ResponseLike = flext_ldif.FlextLdifProtocols.Ldif.Response
    type ParseResponseLike = flext_ldif.FlextLdifProtocols.Ldif.ParseResponse
    type ValidationResultLike = flext_ldif.FlextLdifProtocols.Ldif.ValidationResult
    type MigrationPipelineResultLike = (
        flext_ldif.FlextLdifProtocols.Ldif.MigrationPipelineResult
    )
    type WriteResponseLike = flext_ldif.FlextLdifProtocols.Ldif.WriteResponse
    type ServerServerLike = flext_ldif.FlextLdifProtocols.Ldif.ServerServer
    type AclBrowsePlacement = tuple[
        flext_ldif.FlextLdifProtocols.Ldif.AclBindLeaf,
        flext_ldif.FlextLdifProtocols.Ldif.AclBindLeaf | None,
        str | None,
        str,
        str | None,
    ]
    """R1 placement of a read or compare grant: subject, subject the session
    must also hold, targetfilter, anchor key, targetscope."""


__all__: list[str] = ["FlextLdifTypesDomain"]
