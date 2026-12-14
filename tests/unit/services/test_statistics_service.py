"""Behavioral tests for public LDIF statistics service APIs.

Every assertion exercises the observable contract of
``LdifClient.calculate_for_entries`` — the ``r[T]`` success outcome and the
public fields of :class:`m.Ldif.EntriesStatistics` (``total_entries`` and the
``DynamicCounts`` distributions). No private attribute, collaborator spying, or
patching of the unit under test is used.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import flext_infra

import tests
from tests import c, p


class TestsFlextLdifStatisticsService:
    """Validate entries statistics generation through public methods only."""

    @staticmethod
    def _entry(dn: str, server_type: str) -> p.Ldif.Entry:
        """Build a real Entry carrying ``server_type`` in its public metadata.

        Returns:
            The resulting ``m.Ldif.Entry``.

        """
        entry = tests.u.Tests.create_real_entry(
            dn=dn,
            attributes={
                "objectClass": [c.Tests.STATS_EXPECTED_OBJECTCLASS, "top"],
                "cn": ["stats-user"],
            },
            server_type=server_type,
        )
        if entry.metadata is None:
            return entry
        metadata_with_server = entry.metadata.model_copy(
            update={
                "extensions": {**entry.metadata.extensions, "server_type": server_type},
            },
        )
        return entry.model_copy(update={"metadata": metadata_with_server})

    def _entries(self, count: int) -> list[p.Ldif.Entry]:
        """Build ``count`` entries alternating across the known server types.

        Returns:
            The resulting ``list[p.Ldif.Entry]``.

        """
        server_types = c.Tests.STATS_SERVER_TYPES
        return [
            self._entry(
                f"cn=stats-{index},dc=example,dc=com",
                server_types[index % len(server_types)],
            )
            for index in range(count)
        ]

    def test_returns_success_result_for_entry_list(
        self,
        api: p.Ldif.LdifClient,
    ) -> None:
        """Test returns success result for entry list."""
        result = api.calculate_for_entries(self._entries(2))

        stats: p.Ldif.EntriesStatistics = tests.u.Tests.assert_success(result)
        tests.tm.that(stats, is_=tests.m.Ldif.EntriesStatistics)

    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        c.Aggregation.COUNT, [0, 1, 2, 5]
    )
    def test_total_entries_equals_input_count(
        self,
        api: p.Ldif.LdifClient,
        count: int,
    ) -> None:
        """Test total entries equals input count."""
        result = api.calculate_for_entries(self._entries(count))

        stats: p.Ldif.EntriesStatistics = tests.u.Tests.assert_success(result)
        tests.tm.that(stats.total_entries, eq=count)

    def test_object_class_distribution_counts_shared_objectclass(
        self,
        api: p.Ldif.LdifClient,
    ) -> None:
        """Test object class distribution counts shared objectclass."""
        result = api.calculate_for_entries(self._entries(3))

        stats: p.Ldif.EntriesStatistics = tests.u.Tests.assert_success(result)
        tests.tm.that(
            stats.object_class_distribution.get(c.Tests.STATS_EXPECTED_OBJECTCLASS, 0),
            eq=3,
        )
        tests.tm.that(stats.object_class_distribution.get("top", 0), eq=3)

    def test_server_type_distribution_partitions_by_server_type(
        self,
        api: p.Ldif.LdifClient,
    ) -> None:
        """Test server type distribution partitions by server type."""
        entries = [
            self._entry("cn=stats-rfc,dc=example,dc=com", c.Tests.RFC),
            self._entry("cn=stats-oid,dc=example,dc=com", c.Tests.OID),
        ]

        result = api.calculate_for_entries(entries)

        stats: p.Ldif.EntriesStatistics = tests.u.Tests.assert_success(result)
        tests.tm.that(stats.server_type_distribution.get(c.Tests.RFC, 0), eq=1)
        tests.tm.that(stats.server_type_distribution.get(c.Tests.OID, 0), eq=1)

    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "server_type", [c.Tests.RFC, c.Tests.OID]
    )
    def test_single_server_type_produces_single_count(
        self,
        api: p.Ldif.LdifClient,
        server_type: str,
    ) -> None:
        """Test single server type produces single count."""
        entries = [
            self._entry(f"cn=stats-{index},dc=example,dc=com", server_type)
            for index in range(3)
        ]

        result = api.calculate_for_entries(entries)

        stats: p.Ldif.EntriesStatistics = tests.u.Tests.assert_success(result)
        tests.tm.that(stats.server_type_distribution.get(server_type, 0), eq=3)

    @staticmethod
    def test_empty_entries_yields_zero_totals_and_empty_distributions(
        api: p.Ldif.LdifClient,
    ) -> None:
        """Test empty entries yields zero totals and empty distributions."""
        result = api.calculate_for_entries([])

        stats: p.Ldif.EntriesStatistics = tests.u.Tests.assert_success(result)
        tests.tm.that(stats.total_entries, eq=0)
        tests.tm.that(len(stats.object_class_distribution), eq=0)
        tests.tm.that(len(stats.server_type_distribution), eq=0)

    def test_parse_response_input_equals_entry_list_input(
        self,
        api: p.Ldif.LdifClient,
    ) -> None:
        """Test parse response input equals entry list input."""
        entries = [
            self._entry("cn=stats-parse,dc=example,dc=com", c.Tests.RFC),
            self._entry("cn=stats-parse2,dc=example,dc=com", c.Tests.OID),
        ]
        parse_response = tests.m.Ldif.ParseResponse.model_validate({
            "entries": entries,
            "statistics": tests.m.Ldif.Statistics(),
            "detected_server_type": c.Ldif.ServerTypes.RFC,
        })

        from_list: p.Ldif.EntriesStatistics = tests.u.Tests.assert_success(
            api.calculate_for_entries(entries),
        )
        from_response: p.Ldif.EntriesStatistics = tests.u.Tests.assert_success(
            api.calculate_for_entries(parse_response),
        )

        tests.tm.that(from_response.model_dump(), eq=from_list.model_dump())

    def test_repeated_calls_are_idempotent(self, api: p.Ldif.LdifClient) -> None:
        """Test repeated calls are idempotent."""
        entries = self._entries(4)

        first: p.Ldif.EntriesStatistics = tests.u.Tests.assert_success(
            api.calculate_for_entries(entries),
        )
        second: p.Ldif.EntriesStatistics = tests.u.Tests.assert_success(
            api.calculate_for_entries(entries),
        )

        tests.tm.that(first.model_dump(), eq=second.model_dump())
