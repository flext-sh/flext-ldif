"""Data-driven unit tests for FlextLdifDetector service.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import flext_infra

import tests
from tests import c, p

if TYPE_CHECKING:
    from pathlib import Path


class TestsFlextLdifDetectorService:
    """Cover detector service branches using flat constants."""

    @staticmethod
    def test_detect_fails_when_no_inputs_given(api: p.Ldif.LdifClient) -> None:
        """Test detect fails when no inputs given."""
        result = api.detect_server_type()
        tests.tm.fail(result, has="must be provided")

    @staticmethod
    def test_detect_fails_when_file_is_missing(
        api: p.Ldif.LdifClient,
        tmp_path: Path,
    ) -> None:
        """Test detect fails when file is missing."""
        missing = tmp_path / c.Tests.DETECTOR_MISSING_PATH_NAME
        result = api.detect_server_type(ldif_path=missing)
        tests.tm.fail(result, has="not found")

    @staticmethod
    def test_detect_fails_when_file_has_invalid_utf8(
        api: p.Ldif.LdifClient,
        tmp_path: Path,
    ) -> None:
        """Test detect fails when file has invalid utf8."""
        bad_file = tmp_path / c.Tests.DETECTOR_BAD_ENCODING_FILENAME
        bad_file.write_bytes(c.Tests.DETECTOR_INVALID_UTF8_BYTES)
        result = api.detect_server_type(ldif_path=bad_file)
        tests.tm.fail(result)

    @staticmethod
    def test_detect_from_file_succeeds(
        api: p.Ldif.LdifClient,
        tmp_path: Path,
    ) -> None:
        """Test detect from file succeeds."""
        ldif_file = tmp_path / c.Tests.DETECTOR_RFC_FILENAME
        ldif_file.write_text(c.Tests.DETECTOR_RFC_SNIPPET, encoding="utf-8")

        result = api.detect_server_type(ldif_path=ldif_file)
        detection: p.Ldif.ServerDetectionResult = tests.u.Tests.assert_success(result)

        tests.tm.that(detection, is_=tests.m.Ldif.ServerDetectionResult)
        tests.tm.that(detection.detected_server_type, none=False)
        tests.tm.ok(detection.confidence >= c.Tests.DETECTOR_CONFIDENCE_THRESHOLD)

    @staticmethod
    def test_detect_from_string_returns_detection_result(
        api: p.Ldif.LdifClient,
    ) -> None:
        """Test detect from string returns detection result."""
        result = api.detect_server_type(ldif_content=c.Tests.DETECTOR_RFC_SNIPPET)
        detection: p.Ldif.ServerDetectionResult = tests.u.Tests.assert_success(result)

        tests.tm.that(detection, is_=tests.m.Ldif.ServerDetectionResult)
        tests.tm.that(detection.is_confident, none=False)

    @staticmethod
    def test_detect_rfc_snippet_keeps_generic_score_and_no_patterns(
        api: p.Ldif.LdifClient,
    ) -> None:
        """Test detect rfc snippet keeps generic score and no patterns."""
        result = api.detect_server_type(ldif_content=c.Tests.DETECTOR_RFC_SNIPPET)
        detection: p.Ldif.ServerDetectionResult = tests.u.Tests.assert_success(result)

        generic_server_type = tests.u.Ldif.resolve_server_type_value("GENERIC")
        tests.tm.ok(bool(detection.detected_server_type))
        tests.tm.that(detection.scores[generic_server_type], eq=1)
        tests.tm.that(detection.patterns_found, eq=[])

    @staticmethod
    def test_detect_oid_snippet_reports_acl_patterns(
        api: p.Ldif.LdifClient,
    ) -> None:
        """Test detect oid snippet reports acl patterns."""
        result = api.detect_server_type(ldif_content=c.Tests.DETECTOR_OID_SNIPPET)
        detection: p.Ldif.ServerDetectionResult = tests.u.Tests.assert_success(result)

        tests.tm.ok(any("ACL" in pattern for pattern in detection.patterns_found))

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("scenario", "snippet", "expected_type"),
        tuple(
            (scenario, data[0], data[1])
            for scenario, data in c.Tests.DETECTOR_SERVER_SNIPPETS.items()
        ),
    )
    def test_detect_recognises_server_types_from_snippets(
        scenario: str,
        snippet: str,
        expected_type: str,
        api: p.Ldif.LdifClient,
    ) -> None:
        """Test detect recognises server types from snippets."""
        result = api.detect_server_type(ldif_content=snippet)
        detection: p.Ldif.ServerDetectionResult = tests.u.Tests.assert_success(
            result,
            error_msg=f"detection failed for {scenario}",
        )

        tests.tm.that(detection, is_=tests.m.Ldif.ServerDetectionResult)
        tests.tm.that(detection.detected_server_type.lower(), has=expected_type.lower())

    @staticmethod
    def test_detect_respects_max_lines_limit(api: p.Ldif.LdifClient) -> None:
        """Test detect respects max lines limit."""
        long_content = (c.Tests.DETECTOR_OID_SNIPPET + "\n") * 50
        result = api.detect_server_type(
            ldif_content=long_content,
            max_lines=c.Tests.DETECTOR_MAX_LINES_SMALL,
        )
        detection: p.Ldif.ServerDetectionResult = tests.u.Tests.assert_success(result)

        tests.tm.that(detection, is_=tests.m.Ldif.ServerDetectionResult)
        tests.tm.ok(0.0 <= detection.confidence <= 1.0)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("scenario", "snippet"),
        [
            ("oud", c.Tests.DETECTOR_OUD_SNIPPET),
            ("openldap", c.Tests.DETECTOR_OPENLDAP_SNIPPET),
        ],
    )
    def test_detect_additional_snippets_return_detection(
        scenario: str,
        snippet: str,
        api: p.Ldif.LdifClient,
    ) -> None:
        """Test detect additional snippets return detection."""
        result = api.detect_server_type(ldif_content=snippet)
        detection: p.Ldif.ServerDetectionResult = tests.u.Tests.assert_success(
            result,
            error_msg=f"detection failed for {scenario}",
        )

        tests.tm.that(detection, is_=tests.m.Ldif.ServerDetectionResult)
        tests.tm.ok(bool(detection.detected_server_type))

    @staticmethod
    def test_detect_is_idempotent_for_same_content(
        api: p.Ldif.LdifClient,
    ) -> None:
        """Test detect is idempotent for same content."""
        first = tests.u.Tests.assert_success(
            api.detect_server_type(ldif_content=c.Tests.DETECTOR_OID_SNIPPET),
        )
        second = tests.u.Tests.assert_success(
            api.detect_server_type(ldif_content=c.Tests.DETECTOR_OID_SNIPPET),
        )

        tests.tm.that(first.detected_server_type, eq=second.detected_server_type)
        tests.tm.that(first.patterns_found, eq=second.patterns_found)

    @staticmethod
    def test_resolve_effective_server_type_from_content(
        api: p.Ldif.LdifClient,
    ) -> None:
        """Test resolve effective server type from content."""
        result = api.resolve_effective_server_type(
            ldif_content=c.Tests.DETECTOR_RFC_SNIPPET,
        )
        server_type = tests.u.Tests.assert_success(result)

        tests.tm.ok(bool(server_type))

    @staticmethod
    def test_resolve_effective_server_type_without_input_falls_back_to_rfc(
        api: p.Ldif.LdifClient,
    ) -> None:
        """Test resolve effective server type without input falls back to rfc."""
        result = api.resolve_effective_server_type()
        server_type = tests.u.Tests.assert_success(result)

        tests.tm.that(server_type, eq=c.Tests.RFC)

    @staticmethod
    def test_resolve_effective_server_type_missing_file_falls_back_to_rfc(
        api: p.Ldif.LdifClient,
        tmp_path: Path,
    ) -> None:
        """Test resolve effective server type missing file falls back to rfc."""
        missing = tmp_path / c.Tests.DETECTOR_MISSING_PATH_NAME

        result = api.resolve_effective_server_type(ldif_path=missing)
        server_type = tests.u.Tests.assert_success(result)

        tests.tm.that(server_type, eq=c.Tests.RFC)
