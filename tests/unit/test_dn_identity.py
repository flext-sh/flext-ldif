"""RFC 4514 DN identity is shared by planning, policy and pruning.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import flext_infra

import tests


class TestsFlextLdifDnIdentity:
    """Native RDN parsing has one decoded, AVA-order-independent identity."""

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("left", "right"),
        [
            ("cn=alpha+uid=123,dc=example", "UID=123+CN=ALPHA,DC=EXAMPLE"),
            (r"cn=alpha\,beta,dc=example", r"cn=alpha\2cbeta,dc=example"),
            (r"cn=alpha\+beta,dc=example", r"cn=alpha\2bbeta,dc=example"),
            ("cn=café,dc=example", r"cn=caf\c3\a9,dc=example"),
            (r"cn=literal\\ab,dc=example", r"cn=literal\5cab,dc=example"),
        ],
    )
    def test_equivalent_spellings_have_one_identity(left: str, right: str) -> None:
        """Equivalent RFC 4514 spellings share one comparison key."""
        tests.tm.that(
            tests.tm.ok(tests.u.Ldif.dn_key(left)),
            eq=tests.tm.ok(tests.u.Ldif.dn_key(right)),
        )
        tests.tm.that(tests.tm.ok(tests.u.Ldif.compare_dns(left, right)), eq=0)

    @staticmethod
    def test_root_dse_has_the_empty_identity() -> None:
        """The root DSE is a legitimate identity, distinct from an upsert target."""
        tests.tm.that(tests.tm.ok(tests.u.Ldif.dn_key("")), eq="")

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("dn", "valid"),
        [
            ("", True),
            ("dc=example", True),
            ("   ", False),
            ("cn=alpha,,dc=example", False),
            (",dc=example", False),
            ("cn=x,", False),
        ],
    )
    def test_root_dse_is_the_only_empty_valid_dn(dn: str, *, valid: bool) -> None:
        """The empty RDNSequence (RFC 4514 section 3) is the valid root DSE DN."""
        tests.tm.that(tests.u.Ldif.validate_dn(dn), eq=valid)
        tests.tm.that(tests.u.Ldif.dn_key(dn).failure, eq=not valid)

    @staticmethod
    def test_identity_does_not_rewrite_the_presentation_normalizer() -> None:
        """Presentation normalization still preserves value case."""
        tests.tm.that(
            tests.tm.ok(tests.u.Ldif.norm("CN=Mixed,DC=Example")),
            eq="cn=Mixed,dc=Example",
        )

    @staticmethod
    def test_normalization_never_drops_an_invalid_rdn() -> None:
        """An invalid RDN fails loud instead of silently changing the subject."""
        tests.tm.fail(tests.u.Ldif.norm(".*,dc=x"))

    @staticmethod
    def test_invalid_utf8_escapes_fail_at_the_parser_boundary() -> None:
        """Malformed encoded values remain failures, never invented identities."""
        tests.tm.fail(tests.u.Ldif.dn_key(r"cn=invalid\ff,dc=example"))
