"""Shared integration pytest fixtures for flext-ldif tests.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import time
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING

import flext_infra
import pytest

import tests
from tests import t, u

if TYPE_CHECKING:
    from collections.abc import Callable, Generator

from tests import p


def _probe_ldap_bind(
    server_url: str,
    admin_dn: str,
    admin_password: str,
) -> p.Result[None]:
    """Probe one LDAP bind, failing with the connectivity error text.

    Returns:
        The resulting ``p.Result[None]``.

    """
    try:
        srv = u.Tests.create_server_from_url(server_url)
        conn = u.Tests.create_connection(
            srv,
            user=admin_dn,
            password=admin_password,
            auto_bind=False,
        )
        bound: bool = conn.bind()
        conn.unbind()
    except u.Tests.ldap_connectivity_errors() as exc:
        return tests.r[None].fail(str(exc), exception=exc)
    else:
        if bound:
            return tests.r[None].ok(None)
        return tests.r[None].fail("LDAP bind returned False")


@flext_infra.FlextInfraTestRunner.nodes.fixture(scope="session")
def ldap_container(worker_id: str) -> t.JsonMapping:
    """Ensure shared OpenLDAP container is available for integration tests.

    Returns:
        The resulting ``t.JsonMapping``.

    """
    docker_control = u.Tests.get_docker_control()
    server_url = f"ldap://localhost:{tests.c.Tests.DOCKER_PORT}"
    lock = u.Tests.FileLock(
        Path.home() / ".flext" / f"{tests.c.Tests.DOCKER_CONTAINER_NAME}.lock",
    )
    with lock:
        execute_result = docker_control.execute()
        if execute_result.failure:
            pytest.fail("OpenLDAP container setup failed after readiness")
        admin_dn, admin_password = u.Tests.get_admin_credentials()
        # Wall-clock deadline: each probe against an unreachable server costs
        # seconds of connect timeout, so counting only the sleeps would let the
        # wait run several times past the budget and trip the pytest-timeout
        # before this fixture can report a clean skip.
        deadline = time.monotonic() + float(tests.c.Tests.DOCKER_PROBE_MAX_WAIT_SECONDS)
        while time.monotonic() < deadline:
            bind_result = _probe_ldap_bind(server_url, admin_dn, admin_password)
            if bind_result.success:
                break
            time.sleep(1.0)
        else:
            pytest.fail("OpenLDAP bind failed after transport readiness")
    return {
        "server_url": server_url,
        "host": "localhost",
        "bind_dn": admin_dn,
        "password": admin_password,
        "base_dn": tests.c.Tests.DOCKER_BASE_DN,
        "port": tests.c.Tests.DOCKER_PORT,
        "use_ssl": False,
        "worker_id": worker_id,
    }


@flext_infra.FlextInfraTestRunner.nodes.fixture
def unique_dn_suffix(worker_id: str, request: t.Tests.FixtureRequest) -> str:
    """Build a unique suffix for LDAP DNs per test execution.

    Returns:
        The resulting ``str``.

    """
    getattr(request, "node", None)
    test_name: Sequence[str] = ()
    test_name_clean: str = "".join(
        ch if ch.isalnum() or ch in {"-", "_"} else "-" for ch in test_name
    )[:20]
    return f"{worker_id}-{int(time.time() * 1000)}-{test_name_clean}"


@flext_infra.FlextInfraTestRunner.nodes.fixture
def make_test_username(unique_dn_suffix: str) -> Callable[[str], str]:
    """Return a factory that creates unique usernames."""

    def _make(username: str) -> str:
        return f"{username}-{unique_dn_suffix}"

    return _make


@flext_infra.FlextInfraTestRunner.nodes.fixture
def make_test_base_dn(unique_dn_suffix: str) -> Callable[[str], str]:
    """Return a factory that creates unique test base DNs."""

    def _make(ou: str) -> str:
        return f"ou={ou}-{unique_dn_suffix},{tests.c.Tests.DOCKER_BASE_DN}"

    return _make


@flext_infra.FlextInfraTestRunner.nodes.fixture
def ldap_connection(ldap_container: t.JsonMapping) -> Generator[p.Ldif.Ldap3Connection]:
    """Provide a bound LDAP connection for integration tests.

    Yields:
        Each ``p.Ldif.Ldap3Connection``.

    """
    server_url = str(ldap_container["server_url"])
    bind_dn = str(ldap_container["bind_dn"])
    password = str(ldap_container["password"])
    srv = u.Tests.create_server_from_url(server_url)
    conn = u.Tests.create_connection(
        srv,
        user=bind_dn,
        password=password,
        auto_bind=False,
    )
    try:
        bind_ok: bool = conn.bind()
        if not bind_ok:
            pytest.fail(
                f"LDAP server not available at {server_url} for bind_dn={bind_dn}",
            )
    except u.Tests.ldap_connectivity_errors() as exc:
        pytest.fail(f"LDAP server not available: {exc}")
    yield conn
    conn.unbind()


@flext_infra.FlextInfraTestRunner.nodes.fixture
def clean_test_ou(
    ldap_connection: p.Ldif.Ldap3Connection, make_test_base_dn: Callable[[str], str]
) -> Generator[str]:
    """Create and clean up an isolated OU for integration tests.

    Yields:
        Each ``str``.

    """
    test_ou_dn = make_test_base_dn("FlextLdifTests")
    ldap_connection.search(
        test_ou_dn,
        "(objectClass=*)",
        search_scope=tests.c.Ldap3SearchScope.SUBTREE.value,
    )
    entries: Sequence[p.Ldif.Ldap3Entry] = list(ldap_connection.entries)
    if entries:
        dns_to_delete: Sequence[str] = [str(entry.entry_dn) for entry in entries]
        for dn in reversed(dns_to_delete):
            ldap_connection.delete(dn)
    ldap_connection.add(test_ou_dn, ["organizationalUnit"], {"ou": "FlextLdifTests"})
    yield test_ou_dn
    ldap_connection.search(
        test_ou_dn,
        "(objectClass=*)",
        search_scope=tests.c.Ldap3SearchScope.SUBTREE.value,
    )
    entries2: Sequence[p.Ldif.Ldap3Entry] = list(ldap_connection.entries)
    if entries2:
        dns_to_delete2: Sequence[str] = [str(entry.entry_dn) for entry in entries2]
        for dn in reversed(dns_to_delete2):
            ldap_connection.delete(dn)
