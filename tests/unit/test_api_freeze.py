"""Behavioral contract tests for the flext_ldif root package public surface.

These tests exercise the *observable* import contract that downstream consumers
rely on: which names resolve, that lazy resolution is stable, that facade
aliases point at their canonical owners, and that private implementation
classes stay encapsulated. Nothing here reaches into private attributes of the
unit under test -- every assertion goes through the public package namespace.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import inspect

import flext_infra

import flext_ldif
import tests
from tests.unit import TestsFlextLdifTypingsUnit

REQUIRED_PUBLIC_API: tuple[TestsFlextLdifTypingsUnit.PublicSymbol, ...] = (
    "FlextLdif",
    "FlextLdifConstants",
    "FlextLdifModels",
    "FlextLdifProtocols",
    "FlextLdifServiceBase",
    "FlextLdifSettings",
    "FlextLdifShared",
    "FlextLdifTypes",
    "FlextLdifUtilities",
    "__author__",
    "__author_email__",
    "__description__",
    "__license__",
    "__title__",
    "__url__",
    "__version__",
    "__version_info__",
    "c",
    "d",
    "e",
    "h",
    "ldif",
    "m",
    "p",
    "r",
    "s",
    "settings",
    "t",
    "u",
    "x",
)
PUBLIC_API: tuple[TestsFlextLdifTypingsUnit.PublicSymbol, ...] = tuple(
    flext_ldif.__all__
)

# Public symbols that consumers use as types (subclass / instantiate / isinstance).
CLASS_SYMBOLS: tuple[TestsFlextLdifTypingsUnit.PublicSymbol, ...] = tuple(
    name for name in PUBLIC_API if name.startswith("FlextLdif")
)

# Metadata strings exposed at the package root.
METADATA_STRING_SYMBOLS: tuple[TestsFlextLdifTypingsUnit.PublicSymbol, ...] = (
    "__author__",
    "__author_email__",
    "__description__",
    "__license__",
    "__title__",
    "__url__",
    "__version__",
)

# Facade alias -> canonical owner name. Aliases MUST be the *same object* so that
# `isinstance(x, m.Entry)` and `flext_ldif.FlextLdifModels.Entry`
# agree for every consumer.
FACADE_ALIAS_OWNERS: tuple[
    tuple[
        TestsFlextLdifTypingsUnit.PublicSymbol, TestsFlextLdifTypingsUnit.PublicSymbol
    ],
    ...,
] = (
    ("c", "FlextLdifConstants"),
    ("m", "FlextLdifModels"),
    ("p", "FlextLdifProtocols"),
    ("s", "FlextLdifServiceBase"),
    ("t", "FlextLdifTypes"),
    ("u", "FlextLdifUtilities"),
)

# Implementation classes that live behind their canonical owner modules and must
# never leak onto the package root.
PRIVATE_ROOT_SYMBOLS: tuple[TestsFlextLdifTypingsUnit.PublicSymbol, ...] = (
    "FlextLdifConstantsBase",
    "FlextLdifConstantsEnums",
    "FlextLdifModelsBases",
    "FlextLdifModelsDomainEntry",
    "FlextLdifProtocolsBase",
    "FlextLdifTypesBase",
    "FlextLdifUtilitiesDN",
    "FlextLdifServersBaseSchema",
    "FlextLdifServersOidAcl",
    "FlextLdifServersOudAcl",
    "FlextLdifServersRfcAcl",
)


class TestsFlextLdifApiFreeze:
    """Validate the observable public import contract of ``flext_ldif``."""

    @staticmethod
    def test_all_retains_the_consumer_facade_contract() -> None:
        """Generated exports retain required consumer names as the API grows."""
        tests.tm.that(set(REQUIRED_PUBLIC_API) - set(flext_ldif.__all__), eq=set[str]())

    @staticmethod
    def test_all_entries_are_unique() -> None:
        """The advertised surface never lists a name twice."""
        tests.tm.that(list(flext_ldif.__all__), unique=True)

    @staticmethod
    def test_public_surface_and_private_symbols_are_disjoint() -> None:
        """No private implementation class is advertised as public."""
        tests.tm.that(set(PUBLIC_API) & set(PRIVATE_ROOT_SYMBOLS), eq=set[str]())

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize("symbol", PUBLIC_API)
    def test_public_symbol_resolves_to_a_real_object(
        symbol: TestsFlextLdifTypingsUnit.PublicSymbol,
    ) -> None:
        """Accessing any advertised name yields a bound, non-None object."""
        tests.tm.that(getattr(flext_ldif, symbol), ne=None)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize("symbol", PUBLIC_API)
    def test_lazy_resolution_is_idempotent(
        symbol: TestsFlextLdifTypingsUnit.PublicSymbol,
    ) -> None:
        """Repeated access returns the identical object (stable identity)."""
        first = getattr(flext_ldif, symbol)
        second = getattr(flext_ldif, symbol)
        tests.tm.ok(first is second)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize("symbol", PUBLIC_API)
    def test_public_symbol_is_discoverable_via_dir(
        symbol: TestsFlextLdifTypingsUnit.PublicSymbol,
    ) -> None:
        """Every public name shows up in ``dir()`` for interactive discovery."""
        tests.tm.ok(symbol in dir(flext_ldif))

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize("symbol", CLASS_SYMBOLS)
    def test_flext_symbols_resolve_to_classes(
        symbol: TestsFlextLdifTypingsUnit.PublicSymbol,
    ) -> None:
        """Every ``FlextLdif*`` public name is a class consumers can use."""
        tests.tm.ok(inspect.isclass(getattr(flext_ldif, symbol)))

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("alias", "owner"), FACADE_ALIAS_OWNERS
    )
    def test_facade_alias_is_its_canonical_owner(
        alias: TestsFlextLdifTypingsUnit.PublicSymbol,
        owner: TestsFlextLdifTypingsUnit.PublicSymbol,
    ) -> None:
        """Short facade aliases are the same object as their named owner."""
        tests.tm.ok(getattr(flext_ldif, alias) is getattr(flext_ldif, owner))

    @staticmethod
    def test_ldif_singleton_is_a_flext_ldif_instance() -> None:
        """The ``ldif`` convenience handle is an instance of ``FlextLdif``."""
        tests.tm.that(type(tests.ldif), eq=flext_ldif.FlextLdif)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "symbol", METADATA_STRING_SYMBOLS
    )
    def test_metadata_strings_are_non_empty_strings(
        symbol: TestsFlextLdifTypingsUnit.PublicSymbol,
    ) -> None:
        """Package metadata is exposed as populated strings."""
        value = getattr(flext_ldif, symbol)
        tests.tm.that(value, is_=str)
        tests.tm.that(value, ne="")

    @staticmethod
    def test_version_info_is_a_tuple() -> None:
        """``__version_info__`` is exposed as a tuple for structured checks."""
        tests.tm.that(flext_ldif.__version_info__, is_=tuple)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "symbol", PRIVATE_ROOT_SYMBOLS
    )
    def test_private_symbol_is_not_advertised(
        symbol: TestsFlextLdifTypingsUnit.PublicSymbol,
    ) -> None:
        """Implementation classes never appear in the advertised surface."""
        tests.tm.fail(symbol in flext_ldif.__all__)

    @staticmethod
    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        "symbol", PRIVATE_ROOT_SYMBOLS
    )
    def test_private_symbol_is_not_accessible_from_root(
        symbol: TestsFlextLdifTypingsUnit.PublicSymbol,
    ) -> None:
        """Accessing a private implementation class raises ``AttributeError``."""
        with flext_infra.FlextInfraTestRunner.nodes.raises(AttributeError):
            getattr(flext_ldif, symbol)

    @staticmethod
    def test_unknown_attribute_raises_attribute_error() -> None:
        """The lazy ``__getattr__`` rejects names outside the public surface."""
        missing_name = "FlextLdifDoesNotExist"
        with flext_infra.FlextInfraTestRunner.nodes.raises(AttributeError):
            getattr(flext_ldif, missing_name)
