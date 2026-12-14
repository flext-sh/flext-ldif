"""Single-RDN parsing through the native RFC 4514 parser.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import Sequence
from functools import lru_cache
from typing import TYPE_CHECKING

from ldap3.core.exceptions import LDAPInvalidDnError
from ldap3.utils.dn import parse_dn

import flext_ldif
from flext_ldif import t
from flext_ldif._utilities import _dn

if TYPE_CHECKING:
    from flext_ldif import p


class FlextLdifUtilitiesDNRdn:
    """Return decoded attribute/value pairs for one RDN."""

    @staticmethod
    def parse_rdn(rdn: str) -> p.Result[t.MutableStrPairSequence]:
        """Parse one RDN, preserving its AVAs and decoded UTF-8 values.

        Returns:
            Native parsed pairs, or the original parsing/decoding failure.

        """
        return FlextLdifUtilitiesDNRdn.parse_rdns(rdn).flat_map(
            lambda rdns: (
                flext_ldif.r[t.MutableStrPairSequence].ok(list(rdns[0]))
                if len(rdns) == 1 and rdns[0]
                else flext_ldif.r[t.MutableStrPairSequence].fail(
                    "Expected one nonempty RDN"
                )
            )
        )

    @staticmethod
    def parse_rdns(dn: str) -> p.Result[Sequence[t.StrPairSequence]]:
        """Parse every RDN of one DN through a single native parse.

        Returns:
            Decoded pairs grouped per RDN, or the parsing/decoding failure.

        """
        try:
            return flext_ldif.r[Sequence[t.StrPairSequence]].ok(
                FlextLdifUtilitiesDNRdn._parsed_rdns(dn)
            )
        except (LDAPInvalidDnError, UnicodeError) as exc:
            return flext_ldif.r[Sequence[t.StrPairSequence]].fail_op("DN parsing", exc)

    @staticmethod
    @lru_cache(maxsize=1 << 17)
    def _parsed_rdns(dn: str) -> tuple[tuple[tuple[str, str], ...], ...]:
        """Group the decoded AVAs of one DN per RDN.

        Cached: a migration resolves the same DNs for every entry naming them.

        Returns:
            The resulting ``tuple[tuple[tuple[str, str], ...], ...]``.

        """
        rdns: list[list[tuple[str, str]]] = [[]]
        for attribute, value, separator in parse_dn(dn, strip=True):
            rdns[-1].append((
                attribute.lower(),
                _dn.FlextLdifUtilitiesDNEscape.unesc(value),
            ))
            if separator == ",":
                rdns.append([])
        return tuple(tuple(rdn) for rdn in rdns)


__all__: list[str] = ["FlextLdifUtilitiesDNRdn"]
