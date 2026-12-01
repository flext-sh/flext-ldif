# FLEXT-LDIF Configuration

<!-- TOC START -->

- [Configuration Overview](#configuration-overview)
- [FlextLdifSettings](#flextldifsettings)
- [Environment Variables](#environment-variables)
- [Binding Settings to the Facade](#binding-settings-to-the-facade)
- [Validating Settings](#validating-settings)
- [Configuration Reference](#configuration-reference)

<!-- TOC END -->

**Version**: 0.12.0-dev | **Updated**: November 30, 2026

This document covers the runtime settings of FLEXT-LDIF: the settings model,
its environment variables, and how a facade instance binds them.

## Configuration Overview

FLEXT-LDIF reads its settings once, at the boundary, into a validated model:

1. **Defaults** declared on `FlextLdifSettings`.
1. **Environment** variables with the `FLEXT_LDIF_` prefix.
1. **Instance settings** bound on a facade copy with `ldif(settings=...)`.

Every service on the facade reads the bound settings; nothing re-reads the
environment after construction.

## FlextLdifSettings

`FlextLdifSettings` inherits the FLEXT CLI and core settings and adds the
namespaced `Ldif` branch:

```python
from __future__ import annotations

from flext_ldif import FlextLdifSettings, u

settings = FlextLdifSettings.model_validate({
    "Ldif": {"ldif_encoding": "utf-8", "ldif_strict_validation": True},
})

u.Cli.formatters_print(f"Encoding: {settings.Ldif.ldif_encoding}")
u.Cli.formatters_print(f"Strict validation: {settings.Ldif.ldif_strict_validation}")
```

The process-wide instance is exported as `settings`:

```python
from flext_ldif import settings

strict = settings.Ldif.ldif_strict_validation
```

## Environment Variables

The settings read `FLEXT_LDIF_*` variables natively; nested fields use the `__`
delimiter:

```bash
export FLEXT_LDIF_LDIF__LDIF_ENCODING=utf-8
export FLEXT_LDIF_LDIF__LDIF_STRICT_VALIDATION=true
```

## Binding Settings to the Facade

The `ldif` singleton is callable; calling it returns a configured copy that
leaves the singleton untouched:

```python
from __future__ import annotations

from flext_ldif import FlextLdifSettings, ldif

strict_settings = FlextLdifSettings.model_validate({
    "Ldif": {"ldif_strict_validation": True},
})
strict_api = ldif(settings=strict_settings)

result = strict_api.parse_string("dn: cn=test,dc=example,dc=com\ncn: test\n")
```

A new facade can also be built directly with `FlextLdif(runtime_settings=...)`.

## Validating Settings

Construction validates the input once and raises on an invalid value, so a
misconfigured application never starts:

```python
from __future__ import annotations

from flext_ldif import FlextLdifSettings, c, u

try:
    FlextLdifSettings.model_validate({"Ldif": {"ldif_strict_validation": "maybe"}})
except c.ValidationError as error:
    u.Cli.formatters_print(f"Invalid settings: {error}")
```

## Configuration Reference

| Option                        | Type   | Default   | Environment variable                      |
| ----------------------------- | ------ | --------- | ----------------------------------------- |
| `Ldif.ldif_encoding`          | `str`  | `"utf-8"` | `FLEXT_LDIF_LDIF__LDIF_ENCODING`          |
| `Ldif.ldif_strict_validation` | `bool` | `True`    | `FLEXT_LDIF_LDIF__LDIF_STRICT_VALIDATION` |

The inherited FLEXT core and CLI settings (logging, output) keep their own
documentation in `flext-core` and `flext-cli`.
