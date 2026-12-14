"""Processing Service - Batch and Parallel Entry Processing.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import MutableSequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextvars import copy_context
from typing import TYPE_CHECKING

import flext_ldif
from flext_ldif import p, s, t

if TYPE_CHECKING:
    from collections.abc import Sequence


class FlextLdifProcessing(s[p.Ldif.Response]):
    """Service for batch and parallel entry processing."""

    @staticmethod
    def _process_entry(entry: p.Ldif.Entry) -> p.Ldif.ProcessingResult:
        if entry.dn is None:
            msg = "Entry DN cannot be None"
            raise ValueError(msg)
        dn_str = str(entry.dn)
        if entry.attributes is None:
            msg = "Entry attributes cannot be None"
            raise ValueError(msg)
        attrs_dict = entry.attributes.attributes
        validated: p.Ldif.ProcessingResult = (
            flext_ldif.m.Ldif.ProcessingResult.model_validate({
                "dn": dn_str,
                "attributes": attrs_dict,
            })
        )
        return validated

    def process_entries(
        self,
        entries: Sequence[p.Ldif.Entry],
        options: p.Ldif.ProcessEntriesOptions | None = None,
        **kwargs: t.JsonValue,
    ) -> p.Result[MutableSequence[p.Ldif.ProcessingResult]]:
        """Unified processing method supporting batch and parallel modes.

        Returns:
            The resulting ``p.Result[MutableSequence[p.Ldif.ProcessingResult]]``.

        """
        payload: t.MutableJsonMapping = (
            options.model_dump(mode="python") if options is not None else {}
        )
        payload.update(kwargs)
        validated_options = flext_ldif.m.Ldif.ProcessEntriesOptions.model_validate(
            payload
        )
        if validated_options.parallel:
            max_workers_actual = min(len(entries), validated_options.max_workers)
            with ThreadPoolExecutor(max_workers=max_workers_actual) as executor:
                futures = [
                    executor.submit(copy_context().run, self._process_entry, entry)
                    for entry in entries
                ]
                results = [future.result() for future in as_completed(futures)]
            return flext_ldif.r[MutableSequence[p.Ldif.ProcessingResult]].ok(results)
        _ = validated_options.batch_size
        return (
            flext_ldif
            .r[MutableSequence[p.Ldif.ProcessingResult]]
            .from_result(flext_ldif.u.process(entries, self._process_entry))
            .map(list)
        )


__all__: list[str] = ["FlextLdifProcessing"]
