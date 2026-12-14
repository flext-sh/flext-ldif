"""Ordered LDIF transformations using the canonical result traversal.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import Sequence
from functools import partial
from typing import TYPE_CHECKING, override

import flext_ldif
from flext_ldif import c, m, p, s, services

if TYPE_CHECKING:
    from typing import Self


class FlextLdifProcessingPipeline(
    s[Sequence[p.Ldif.Entry]],
    m.Ldif.RegistryPortOptions,
    m.Ldif.ProcessingPipelineOptions,
):
    """Apply DN, attribute and dialect transforms in their declared order.

    The dialect transform receives the access groups the source dialect
    verifies within the batch itself, so ACL group subjects convert only for
    groups whose entries are part of the migrated population.
    """

    @classmethod
    def for_servers(
        cls,
        *,
        registry: p.Registry,
        runtime_settings: p.Ldif.Settings | None = None,
        source_server: str | c.Ldif.ServerTypes,
        target_server: str | c.Ldif.ServerTypes,
        base_dn: str = "",
    ) -> Self:
        """Construct one configured pipeline with its explicit registry port.

        Returns:
            A configured ``FlextLdifProcessingPipeline`` instance.

        """
        return cls(
            transform_config=m.Ldif.TransformConfig.servers(
                source_server=flext_ldif.u.Ldif.normalize_server_type(source_server),
                target_server=flext_ldif.u.Ldif.normalize_server_type(target_server),
                base_dn=base_dn,
            ),
            registry=registry,
            runtime_settings=runtime_settings,
        )

    @override
    def execute(self) -> p.Result[Sequence[p.Ldif.Entry]]:
        """Transform each complete batch before starting the following stage.

        Returns:
            The resulting ``p.Result[Sequence[p.Ldif.Entry]]``.

        """
        batch = self.entries_input
        if batch is None:
            return flext_ldif.r[Sequence[p.Ldif.Entry]].fail("No entries provided")
        configuration = self.transform_config or m.Ldif.TransformConfig()
        process = configuration.process_config
        if configuration.normalize_dns and process is not None:
            options = process.dn_config or m.Ldif.DnNormalizationConfig()
            result = flext_ldif.r.traverse(
                batch,
                partial(
                    flext_ldif.u.Ldif.normalize_entry_dn,
                    case=(
                        c.Ldif.CaseFoldOption(options.case_fold)
                        if options.case_fold is not None
                        else c.Ldif.CaseFoldOption.NONE
                    ),
                    spaces=(
                        c.Ldif.SpaceHandlingOption(options.space_handling)
                        if options.space_handling is not None
                        else c.Ldif.SpaceHandlingOption.PRESERVE
                    ),
                    validate=options.validate_before,
                ),
            )
            if result.failure:
                return flext_ldif.r[Sequence[p.Ldif.Entry]].from_failure(result)
            batch = result.value
        if configuration.normalize_attrs and process is not None:
            attr_options = process.attr_config or m.Ldif.AttrNormalizationConfig()
            result = flext_ldif.r.traverse(
                batch,
                partial(
                    flext_ldif.u.Ldif.normalize_entry_attrs,
                    case_fold_names=attr_options.case_fold_names,
                    trim_values=attr_options.trim_values,
                    remove_empty=attr_options.remove_empty,
                ),
            )
            if result.failure:
                return flext_ldif.r[Sequence[p.Ldif.Entry]].from_failure(result)
            batch = result.value
        if process is not None and process.source_server and process.target_server:
            source_server = flext_ldif.u.Ldif.normalize_server_type(
                process.source_server
            )
            entries = batch
            target_server = flext_ldif.u.Ldif.normalize_server_type(
                process.target_server
            )
            acl_conversion = (
                services
                .FlextLdifServer(registry=self.registry)
                .acl(source_server)
                .flat_map(
                    lambda acl: acl.convert_directory_acls(
                        entries,
                        target_server_type=target_server,
                        suffix=process.base_dn or "",
                    ),
                )
            )
            if acl_conversion.failure:
                return flext_ldif.r[Sequence[p.Ldif.Entry]].from_failure(acl_conversion)
            transformer = services.FlextLdifTransformer(
                source_server=source_server,
                target_server=target_server,
                base_dn=process.base_dn,
                acl_conversion=acl_conversion.value,
                registry=self.registry,
                runtime_settings=self.settings,
            )
            result = flext_ldif.r.traverse(batch, transformer.apply)
            if result.failure:
                return flext_ldif.r[Sequence[p.Ldif.Entry]].from_failure(result)
            batch = result.value
        return flext_ldif.r[Sequence[p.Ldif.Entry]].ok(list(batch))


__all__: list[str] = ["FlextLdifProcessingPipeline"]
