"""Configuration management for LDIF operations using Pydantic models with validation.

This module manages all configuration aspects for flext-ldif package including
parsing, writing, server detection, and validation settings. Provides
comprehensive LDIF processing configuration with server-specific servers
handling, format options for parsing and writing, and advanced validation rules.

The project branch is ``settings.Ldif``. Case-insensitive environment loading
retains the existing ``FLEXT_LDIF_LDIF__*`` nested input names.

Copyright (c) 2025 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT

"""

from __future__ import annotations

from typing import Annotated, ClassVar

from flext_cli import FlextCliSettings
from flext_core import FlextSettings, FlextSettingsConfig, m


class FlextLdifSettings(FlextCliSettings, FlextSettings):
    """LDIF processing settings inheriting base FLEXT configuration."""

    class LdifSettings(m.BaseModel):
        """Namespaced LDIF runtime settings."""

        ldif_encoding: Annotated[
            str,
            m.Field(description="Default encoding for LDIF read/write operations"),
        ] = "utf-8"
        ldif_strict_validation: Annotated[
            bool,
            m.Field(description="Enable strict LDIF validation rules"),
        ] = True

    model_config: ClassVar[FlextSettingsConfig.SettingsConfigDict] = (
        FlextSettingsConfig.SettingsConfigDict(
            env_prefix="FLEXT_LDIF_",
            extra="ignore",
        )
    )

    Ldif: FlextLdifSettings.LdifSettings = m.Field(
        default_factory=LdifSettings,
        description="Namespaced LDIF settings branch.",
    )


settings: FlextLdifSettings
"""The process-wide validated settings singleton; resolved on first read."""


def __getattr__(name: str) -> FlextLdifSettings:
    """Resolve the settings singleton only when it is read.

    Returns:
        The validated process-wide singleton.

    Raises:
        AttributeError: For any other name.

    """
    if name == "settings":
        return FlextLdifSettings.fetch_global()
    raise AttributeError(name)


__all__: list[str] = ["FlextLdifSettings", "settings"]
