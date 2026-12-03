# FLEXT-LDIF Troubleshooting

<!-- Revision 2026-12-01.2; Marlon Costa <marlon.costa@datacosmos.com.br>; Datacosmos. -->

<!-- TOC START -->

- [Parse Errors](#parse-errors)
  - [Invalid LDIF Format](#invalid-ldif-format)
  - [Character Encoding](#character-encoding)
- [Validation Errors](#validation-errors)
- [Large Files](#large-files)
- [Result Chains](#result-chains)
- [Debugging](#debugging)
- [Immutable Rule-View Serialization](#immutable-rule-view-serialization)
- [Getting Help](#getting-help)

<!-- TOC END -->

**Version**: 0.12.0-dev | **Updated**: December 1, 2026

This guide covers the failures FLEXT-LDIF reports and how to diagnose them.
For a failed parse or migration result, inspect `result.error`. Validation also
returns a report whose `valid` field determines whether entries passed.

## Parse Errors

### Invalid LDIF Format

**Symptom**: Parse operations fail with format-related error messages.

The parser never drops or merges a record silently. The whole parse fails, and
the error names the physical line (`LDIF line N: <cause>`), when:

- a record cannot become an entry: no `dn:` line (including a first `dn:` behind
  a UTF-8 BOM), or a DN the DN model refuses (the record's first line is named);
- a record line has no `:` separator;
- a record has a second `dn:` line, meaning two records lack the blank line
  between them;
- a `::` value is not valid base64.

Values are kept byte-exact. Only the FILL spaces after the separator are removed.
A base64 value whose bytes are not UTF-8 keeps those bytes in the `str`
(`surrogateescape`); encode it with `c.Ldif.LOSSLESS_BYTES_ERRORS` to get them
back. Attribute names that differ only in case are one attribute, with values in
order, under the record's first spelling.

```python
from flext_ldif import ldif, u

if (
    result := ldif.parse_string(
        "dn: cn=test,dc=example,dc=com\nobjectClass: inetOrgPerson\ncn: test",
    )
).failure:
    u.Cli.formatters_print(result.error)
```

### Character Encoding

`parse_ldif_file` reads UTF-8 by default. Pass the file's encoding when it is
known; an incompatible encoding may fail with a decoding error or decode to
incorrect text without an error:

```python
from pathlib import Path

from flext_ldif import ldif, u

result = ldif.parse_ldif_file(Path("export.ldif"), encoding="latin-1")
if result.failure:
    u.Cli.formatters_print(f"Parse failed: {result.error}")
```

## Validation Errors

`validate_entries` returns a `ValidationResult`; strict validation is a setting,
bound on a facade copy (see [Configuration](configuration.md)):

```python
from flext_ldif import FlextLdifSettings, ldif, u

strict_api = ldif(
    settings=FlextLdifSettings.model_validate({
        "Ldif": {"ldif_strict_validation": True},
    }),
)
parsed = strict_api.parse_string("dn: cn=test,dc=example,dc=com\ncn: test\n")
validation = parsed.flat_map(strict_api.validate_entries)
if validation.failure:
    u.Cli.formatters_print(f"Validation could not run: {validation.error}")
else:
    report = validation.unwrap()
    if not report.valid:
        u.Cli.formatters_print("; ".join(report.errors))
```

Inspect an entry through `dn_str` and `attributes_dict`:

```python
from flext_ldif import ldif, u

entries = ldif.parse_string("dn: cn=test,dc=example,dc=com\ncn: test\n").unwrap()
for entry in entries.entries:
    object_classes = entry.attributes_dict.get("objectClass", [])
    if not object_classes:
        u.Cli.formatters_print(f"{entry.dn_str}: no objectClass")
```

## Large Files

The parser holds the whole file in memory. For exports larger than the host can
hold, split the file on record boundaries with external tools and parse each part;
`grep -c "^dn:" export.ldif` counts records without loading them.

## Result Chains

`parse_string` and `parse_ldif_file` return a `ParseResponse`; chain on the
result, reject an invalid validation report, and read `.entries` at the end:

```python
from flext_ldif import ldif, p, r, u

result = (
    ldif
    .parse_string("dn: cn=test,dc=example,dc=com\ncn: test\n")
    .flat_map(
        lambda response: ldif.validate_entries(response).flat_map(
            lambda report: (
                r[p.Ldif.ParseResponse].ok(response)
                if report.valid
                else r[p.Ldif.ParseResponse].fail("; ".join(report.errors))
            ),
        ),
    )
    .map(lambda response: response.entries)
    .map_error(lambda error: f"Processing chain failed: {error}")
)
if result.success:
    u.Cli.formatters_print(f"{len(result.unwrap())} valid entries")
```

## Debugging

`calculate_for_entries` summarizes what was parsed, and `detect_server_type`
reports which server dialect the content matches:

```python
from flext_ldif import ldif, u

content = "dn: cn=test,dc=example,dc=com\ncn: test\n"
stats = ldif.parse_string(content).flat_map(ldif.calculate_for_entries)
if stats.success:
    u.Cli.formatters_print(f"Entries: {stats.unwrap().total_entries}")
detection = ldif.detect_server_type(ldif_content=content)
if detection.success:
    u.Cli.formatters_print(f"Server: {detection.unwrap().detected_server_type}")
```

## Immutable Rule-View Serialization

`CategoryRules.category_markers` and `WhitelistRules.schema_oid_filters` expose
immutable mapping views. Their Pydantic computed-field serializers now render those
views as dictionaries for model dumps while preserving immutable property access.
Previously JSON serialization raised `PydanticSerializationError` and Python dumps
emitted serializer warnings for `mappingproxy`. The real-model reproduction now
serializes both fields without warnings. The regression test is
`tests/unit/test_rules_serialization.py`; its native pytest run remains unverified until
the separate LDIF facade schema failure is fixed.

## Getting Help

Open an issue at [GitHub Issues](https://github.com/flext-sh/flext-ldif/issues)
with the `flext_ldif.__version__`, the Python version, the failing call and the
exact `result.error` text.
