"""Behavior tests for public LDIF entry validation via the facade.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import flext_infra

import tests
from tests import c, p

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence


class TestsFlextLdifAnalysisService:
    """Cover the observable contract of ``validate_entries`` via the ldif facade."""

    @staticmethod
    def _make_entry(
        dn: str | None,
        attrs: Mapping[str, Sequence[str]] | None,
    ) -> p.Ldif.Entry:
        """Build a public ``m.Ldif.Entry`` for a validation case.

        Returns:
            The resulting ``m.Ldif.Entry``.

        """
        attributes = (
            None
            if attrs is None
            else tests.m.Ldif.Attributes.model_validate({"attributes": attrs})
        )
        dn_model = tests.m.Ldif.DN(value=dn) if dn is not None else None
        return tests.m.Ldif.Entry(dn=dn_model, attributes=attributes)

    def test_validate_entries_valid_entry_reports_all_valid(
        self,
        api: p.Ldif.LdifClient,
    ) -> None:
        """Test validate entries valid entry reports all valid."""
        entry = self._make_entry(
            c.Tests.ANALYSIS_DN_VALID,
            dict(c.Tests.ANALYSIS_VALID_ENTRY_ATTRS),
        )
        result = api.validate_entries([entry])
        val_result = tests.u.Tests.assert_success(result)
        tests.tm.ok(val_result.valid)
        tests.tm.that(val_result.total_entries, eq=1)
        tests.tm.that(val_result.valid_entries, eq=1)
        tests.tm.that(val_result.invalid_entries, eq=0)
        tests.tm.that(len(val_result.errors), eq=0)

    @staticmethod
    def test_validate_entries_empty_list_is_vacuously_valid(
        api: p.Ldif.LdifClient,
    ) -> None:
        """Test validate entries empty list is vacuously valid."""
        result = api.validate_entries([])
        val_result = tests.u.Tests.assert_success(result)
        tests.tm.that(val_result.total_entries, eq=0)
        tests.tm.that(val_result.valid_entries, eq=0)
        tests.tm.that(val_result.invalid_entries, eq=0)
        tests.tm.ok(val_result.valid)

    @staticmethod
    def test_validate_entries_accepts_parse_response_input(
        api: p.Ldif.LdifClient,
    ) -> None:
        """Test validate entries accepts parse response input."""
        parse_result = api.parse_ldif(c.Tests.ANALYSIS_PARSE_RESPONSE_LDIF)
        parse_resp = tests.u.Tests.assert_success(parse_result)
        result = api.validate_entries(parse_resp)
        val_result = tests.u.Tests.assert_success(result)
        tests.tm.that(val_result.total_entries, eq=2)
        tests.tm.that(val_result.valid_entries, eq=2)
        tests.tm.ok(val_result.valid)

    def test_validate_entries_invalid_attr_name_reports_error(
        self,
        api: p.Ldif.LdifClient,
    ) -> None:
        """Test validate entries invalid attr name reports error."""
        entry = self._make_entry(
            c.Tests.ANALYSIS_DN_VALID,
            dict(c.Tests.ANALYSIS_INVALID_ATTR_ENTRY_ATTRS),
        )
        result = api.validate_entries([entry])
        val_result = tests.u.Tests.assert_success(result)
        tests.tm.fail(val_result.valid)
        tests.tm.that(val_result.invalid_entries, eq=1)
        tests.tm.that(val_result.valid_entries, eq=0)
        tests.tm.ok(len(val_result.errors) > 0)

    def test_validate_entries_none_attributes_reports_invalid(
        self,
        api: p.Ldif.LdifClient,
    ) -> None:
        """Test validate entries none attributes reports invalid."""
        entry = self._make_entry(c.Tests.ANALYSIS_DN_VALID, None)
        result = api.validate_entries([entry])
        val_result = tests.u.Tests.assert_success(result)
        tests.tm.fail(val_result.valid)
        tests.tm.that(val_result.invalid_entries, eq=1)
        tests.tm.ok(len(val_result.errors) > 0)

    def test_validate_entries_mixed_batch_counts_each_side(
        self,
        api: p.Ldif.LdifClient,
    ) -> None:
        """Test validate entries mixed batch counts each side."""
        valid_entry = self._make_entry(
            c.Tests.ANALYSIS_DN_VALID,
            dict(c.Tests.ANALYSIS_VALID_ENTRY_ATTRS),
        )
        invalid_entry = self._make_entry(
            c.Tests.ANALYSIS_DN_VALID,
            dict(c.Tests.ANALYSIS_INVALID_ATTR_ENTRY_ATTRS),
        )
        result = api.validate_entries([valid_entry, invalid_entry])
        val_result = tests.u.Tests.assert_success(result)
        tests.tm.that(val_result.total_entries, eq=2)
        tests.tm.that(val_result.valid_entries, eq=1)
        tests.tm.that(val_result.invalid_entries, eq=1)
        tests.tm.fail(val_result.valid)

    def test_validate_entries_order_independent_for_mixed_batch(
        self,
        api: p.Ldif.LdifClient,
    ) -> None:
        """Test validate entries order independent for mixed batch."""
        valid_entry = self._make_entry(
            c.Tests.ANALYSIS_DN_VALID,
            dict(c.Tests.ANALYSIS_VALID_ENTRY_ATTRS),
        )
        invalid_entry = self._make_entry(
            c.Tests.ANALYSIS_DN_VALID,
            dict(c.Tests.ANALYSIS_INVALID_ATTR_ENTRY_ATTRS),
        )
        forward = tests.u.Tests.assert_success(
            api.validate_entries([valid_entry, invalid_entry]),
        )
        reverse = tests.u.Tests.assert_success(
            api.validate_entries([invalid_entry, valid_entry]),
        )
        tests.tm.that(forward.valid, eq=reverse.valid)
        tests.tm.that(forward.total_entries, eq=reverse.total_entries)
        tests.tm.that(forward.valid_entries, eq=reverse.valid_entries)
        tests.tm.that(forward.invalid_entries, eq=reverse.invalid_entries)

    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "oc_name", c.Tests.VALIDATION_VALID_OC_NAMES
    )
    def test_valid_objectclass_names_pass_validation(
        self,
        oc_name: str,
        api: p.Ldif.LdifClient,
    ) -> None:
        """Test valid objectclass names pass validation."""
        entry = self._make_entry(c.Tests.ANALYSIS_DN_VALID, {"objectClass": [oc_name]})
        result = api.validate_entries([entry])
        val_result = tests.u.Tests.assert_success(result)
        tests.tm.ok(val_result.valid)
        tests.tm.that(val_result.valid_entries, eq=1)

    def test_validate_entries_empty_dn_reports_invalid(
        self,
        api: p.Ldif.LdifClient,
    ) -> None:
        """Test validate entries empty dn reports invalid."""
        entry = self._make_entry("", {"objectClass": ["person"]})
        result = api.validate_entries([entry])
        val_result = tests.u.Tests.assert_success(result)
        tests.tm.fail(val_result.valid)
        tests.tm.that(val_result.invalid_entries, eq=1)
        tests.tm.ok(len(val_result.errors) > 0)

    def test_validate_entries_invalid_objectclass_name_reports_invalid(
        self,
        api: p.Ldif.LdifClient,
    ) -> None:
        """Test validate entries invalid objectclass name reports invalid."""
        entry = self._make_entry(
            c.Tests.ANALYSIS_DN_VALID,
            {"objectClass": [c.Tests.ANALYSIS_OC_INVALID]},
        )
        result = api.validate_entries([entry])
        val_result = tests.u.Tests.assert_success(result)
        tests.tm.fail(val_result.valid)
        tests.tm.that(val_result.invalid_entries, eq=1)
        tests.tm.ok(len(val_result.errors) > 0)

    def test_validate_entries_none_dn_reports_invalid(
        self,
        api: p.Ldif.LdifClient,
    ) -> None:
        """Test validate entries none dn reports invalid."""
        entry = self._make_entry(None, {})
        result = api.validate_entries([entry])
        val_result = tests.u.Tests.assert_success(result)
        tests.tm.fail(val_result.valid)
        tests.tm.that(val_result.invalid_entries, eq=1)
        tests.tm.ok(len(val_result.errors) > 0)
