"""Servers conversion matrix for LDAP server translation.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING

import flext_ldif
from flext_ldif import t
from flext_ldif.services import FlextLdifConversionAcl, FlextLdifConversionEntry

if TYPE_CHECKING:
    from flext_ldif import p
    from flext_ldif.servers import FlextLdifServersBase


class FlextLdifConversion(FlextLdifConversionEntry, FlextLdifConversionAcl):
    """Facade for universal, model-driven server-to-server conversion.

    Composes the entry-conversion concern (which brings metadata / support /
    schema) and the ACL-model concern. State (``dn_registry``, ``base_dn``)
    lives on the entry mixin.
    """

    def dsl_convert_between_servers(
        self,
        source_server: p.Ldif.ServerServer,
        target_server: p.Ldif.ServerServer,
        model_instance: p.Ldif.Entry
        | p.Ldif.SchemaAttribute
        | p.Ldif.SchemaObjectClass
        | p.Ldif.Acl,
    ) -> p.Result[t.Ldif.ConvertedModel]:
        """DSL: orchestrate model conversion between servers.

        Returns:
            The resulting ``p.Result[t.Ldif.ConvertedModel]``.

        """
        if isinstance(model_instance, flext_ldif.m.Ldif.Entry):
            return self._convert_entry(source_server, target_server, model_instance)
        if isinstance(
            model_instance,
            flext_ldif.m.Ldif.SchemaAttribute | flext_ldif.m.Ldif.SchemaObjectClass,
        ):
            source_schema_result = self._resolve_schema_server(
                source_server,
                role="Source",
            )
            if source_schema_result.failure:
                return flext_ldif.r[t.Ldif.ConvertedModel].from_failure(
                    source_schema_result
                )
            target_schema_result = self._resolve_schema_server(
                target_server,
                role="Target",
            )
            if target_schema_result.failure:
                return flext_ldif.r[t.Ldif.ConvertedModel].from_failure(
                    target_schema_result
                )
            return self._convert_schema_model_via_entry(
                source_server,
                target_server,
                model_instance,
                source_schema_result.value,
                target_schema_result.value,
            )
        return self._convert_acl(
            source_server,
            target_server,
            flext_ldif.m.Ldif.Acl.model_validate(model_instance, from_attributes=True),
        )

    def convert_model(
        self,
        source: str
        | p.Ldif.ServerReference
        | p.Ldif.ServerServer
        | FlextLdifServersBase,
        target: str
        | p.Ldif.ServerReference
        | p.Ldif.ServerServer
        | FlextLdifServersBase,
        model_instance: p.Ldif.Entry
        | p.Ldif.SchemaAttribute
        | p.Ldif.SchemaObjectClass
        | p.Ldif.Acl,
    ) -> p.Result[t.Ldif.ConvertedModel]:
        """Convert a model from a source server format to a target server format.

        Returns:
            The resulting ``p.Result[t.Ldif.ConvertedModel]``.

        """
        start_time = time.perf_counter()
        source_format = source if isinstance(source, str) else source.server_type
        target_format = target if isinstance(target, str) else target.server_type
        model_type = type(model_instance).__name__
        conversion_operation = f"convert_{model_type}"
        self.logger.debug(
            "Converting model",
            source_format=source_format,
            target_format=target_format,
            model_type=model_type,
        )
        try:
            source_server = self._resolve_server(source)
            target_server = self._resolve_server(target)
            result = self.dsl_convert_between_servers(
                source_server,
                target_server,
                model_instance,
            )
        except flext_ldif.c.Ldif.EXC_LDIF_PARSE as e:
            result = flext_ldif.r[t.Ldif.ConvertedModel].fail_op("Model conversion", e)
        duration_ms = (time.perf_counter() - start_time) * 1000.0
        items_converted = 1 if result.success else 0
        items_failed = 0 if result.success else 1
        conversion_config = flext_ldif.m.Ldif.ConversionEventConfig(
            conversion_operation=conversion_operation,
            source_format=source_format,
            target_format=target_format,
            items_processed=1,
            items_converted=items_converted,
            items_failed=items_failed,
            conversion_duration_ms=duration_ms,
            error_details=[f"{model_type}: {result.error or 'Unknown error'}"]
            if result.failure
            else [],
        )
        _ = flext_ldif.u.Ldif.log_and_emit_conversion_event(
            logger=self.logger,
            settings=conversion_config,
            log_level="info" if result.success else "error",
        )
        return result


__all__: list[str] = ["FlextLdifConversion"]
