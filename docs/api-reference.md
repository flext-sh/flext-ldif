# FLEXT-LDIF API Reference

<!-- Revision 2026-12-01.2; Marlon Costa <marlon.costa@datacosmos.com.br>; Datacosmos. -->

<!-- TOC START -->

- [Overview](#overview)
- [The Facade](#the-facade)
- [Parsing](#parsing)
- [Writing](#writing)
- [Validation and Statistics](#validation-and-statistics)
- [Entries](#entries)
- [Categorization and Filtering](#categorization-and-filtering)
- [Servers and Detection](#servers-and-detection)
- [ACLs](#acls)
- [Migration](#migration)
- [Error Handling](#error-handling)
- [Related Documentation](#related-documentation)

<!-- TOC END -->

**Version**: 0.12.0-dev | **Updated**: December 1, 2026

## Overview

FLEXT-LDIF processes LDIF through one public facade, `FlextLdif`. Server
specifics (OID, OUD, OpenLDAP, AD and others) are plug-in servers that convert
through the RFC baseline, so any registered pair converts without pairwise code.
Parsing, writing, validation and migration return a `p.Result`. Factory methods
such as `categorization` return configured services; callers must also preserve
exceptions raised by invalid inputs or configuration.

## The Facade

`ldif` is the process-wide `FlextLdif` instance. Calling it returns a configured
copy and leaves the singleton untouched:

```python
from flext_ldif import FlextLdifSettings, ldif

strict = ldif(
    settings=FlextLdifSettings.model_validate({
        "Ldif": {"ldif_strict_validation": True},
    })
)
```

See [Configuration](configuration.md) for the settings model.

## Parsing

| Method                                              | Returns                          |
| --------------------------------------------------- | -------------------------------- |
| `parse_string(content, server_type=None)`           | `p.Result[p.Ldif.ParseResponse]` |
| `parse_ldif_file(path, server_type=None, encoding)` | `p.Result[p.Ldif.ParseResponse]` |
| `parse_ldif(value, *, server_type=None)`            | text or path, same result        |

A `ParseResponse` carries the parsed `entries`:

```python
from flext_ldif import ldif, u

content = "dn: cn=alice,dc=example,dc=com\nobjectClass: person\ncn: alice\nsn: L\n"
result = ldif.parse_string(content)
if result.success:
    entries = result.unwrap().entries
    u.Cli.formatters_print(f"Parsed {len(entries)} entries")
else:
    u.Cli.formatters_print(f"Parse failed: {result.error}")
```

## Writing

| Method                                                                     | Returns                          |
| -------------------------------------------------------------------------- | -------------------------------- |
| `write_to_string(entries, server_type=None, format_options=None)`          | `p.Result[str]`                  |
| `write_ldif_file(entries, path, *, server_type=None, format_options=None)` | `p.Result[p.Ldif.WriteResponse]` |
| `write(entries, *, server_type=None, format_options=None)`                 | `p.Result[p.Ldif.WriteResponse]` |

Each accepts a sequence of entries or a `ParseResponse`:

```python
from pathlib import Path

from flext_ldif import ldif

response = ldif.parse_string("dn: cn=alice,dc=example,dc=com\ncn: alice\n").unwrap()
written = ldif.write_ldif_file(response, Path("out.ldif"))
```

## Validation and Statistics

| Method                            | Returns                                   |
| --------------------------------- | ----------------------------------------- |
| `validate_entries(entries)`       | `p.Result[p.Ldif.ValidationResult]`       |
| `validate_dns(entries)`           | `p.Result[MutableSequence[p.Ldif.Entry]]` |
| `validate_attribute_name(name)`   | `p.Result[bool]`                          |
| `validate_objectclass_name(name)` | `p.Result[bool]`                          |
| `calculate_for_entries(entries)`  | `p.Result[p.Ldif.EntriesStatistics]`      |

`validate_entries` returns a successful result containing a report even when
entries are invalid. Check `report.valid` and inspect `report.errors` after
unwrapping; `result.success` only means the validation operation completed.

```python
from flext_ldif import ldif, u

parsed = ldif.parse_string("dn: cn=alice,dc=example,dc=com\ncn: alice\n")
validation = parsed.flat_map(ldif.validate_entries)
if validation.failure:
    u.Cli.formatters_print(f"Validation could not run: {validation.error}")
else:
    report = validation.unwrap()
    if not report.valid:
        u.Cli.formatters_print("; ".join(report.errors))
```

`EntriesStatistics` reports `total_entries`, `object_class_distribution` and
`server_type_distribution`.

## Entries

| Method                                           | Returns                                 |
| ------------------------------------------------ | --------------------------------------- |
| `create_entry(dn, attributes, objectclasses)`    | `p.Result[p.Ldif.Entry]`                |
| `resolve_entry_dn(entry)`                        | `p.Result[str]`                         |
| `resolve_entry_attributes(entry)`                | `p.Result[t.MutableStrSequenceMapping]` |
| `resolve_entry_objectclasses(entry)`             | `p.Result[MutableSequence[str]]`        |
| `remove_attributes(entry, attributes_to_remove)` | `p.Result[p.Ldif.Entry]`                |

An entry exposes `dn_str` and `attributes_dict` for read access:

```python
from flext_ldif import ldif

response = ldif.parse_string("dn: cn=alice,dc=example,dc=com\ncn: alice\n").unwrap()
entry = response.entries[0]
dn = entry.dn_str
names = entry.attributes_dict.get("cn", [])
```

## Categorization and Filtering

| Method                                                           | Returns                                   |
| ---------------------------------------------------------------- | ----------------------------------------- |
| `categorize_entries(entries)`                                    | `p.Result[p.Ldif.FlexibleCategories]`     |
| `filter_entry_attributes(entry, forbidden_attrs, forbidden_ocs)` | `p.Ldif.Entry`                            |
| `filter_schema_by_oids(schema_entries)`                          | `p.Result[MutableSequence[p.Ldif.Entry]]` |
| `categorization(options=None, base_dn=None, server_type)`        | a configured categorization service       |

## Servers and Detection

| Method                                                  | Returns                                  |
| ------------------------------------------------------- | ---------------------------------------- |
| `server(server_type)`                                   | `p.Result[p.Ldif.ServerServer]`          |
| `list_registered_servers()`                             | `p.Result[MutableSequence[str]]`         |
| `detect_server_type(ldif_path=None, ldif_content=None)` | `p.Result[p.Ldif.ServerDetectionResult]` |
| `register_server(server)` / `unregister_server(type)`   | `p.Result[bool]`                         |

## ACLs

| Method                                             | Returns                                |
| -------------------------------------------------- | -------------------------------------- |
| `parse_acl_string(acl_string, server_type)`        | `p.Result[p.Ldif.Acl]`                 |
| `extract_acls_from_entry(entry, server_type)`      | `p.Result[p.Ldif.AclResponse]`         |
| `evaluate_acl_context(acls, required_permissions)` | `p.Result[p.Ldif.AclEvaluationResult]` |

## Migration

`migrate` runs source → RFC → target over a directory of LDIF files:

```python
from pathlib import Path

from flext_ldif import ldif, u

result = ldif.migrate(
    input_dir=Path("source_oid_ldif"),
    output_dir=Path("target_oud_ldif"),
    source_server="oid",
    target_server="oud",
)
if result.success:
    migrated = result.unwrap()
    u.Cli.formatters_print(f"Migrated {len(migrated.entries)} entries")
    u.Cli.formatters_print(f"Wrote {len(migrated.output_files)} files")
```

`MigrationPipelineResult` carries `entries`, `migrated_schema`, `stats` and
`output_files`. `migration_pipeline(...)` and `processing_pipeline(...)` return
configured pipelines for callers that compose their own steps.

## Error Handling

Results compose with `flat_map`; a validation report still needs its `valid`
field checked:

```python
from flext_ldif import ldif, u

result = ldif.parse_string("dn: cn=a,dc=example,dc=com\ncn: a\n").flat_map(
    ldif.validate_entries,
)
if result.failure:
    u.Cli.formatters_print(f"Failed: {result.error}")
else:
    report = result.unwrap()
    if not report.valid:
        u.Cli.formatters_print("; ".join(report.errors))
```

## Related Documentation

- [Getting Started](getting-started.md)
- [Configuration](configuration.md)
- [Troubleshooting](troubleshooting.md)
- [RFC 2849 - The LDAP Data Interchange Format (LDIF)](https://www.rfc-editor.org/rfc/rfc2849.html)
- [RFC 4512 - LDAP: Technical Specification Road Map](https://www.rfc-editor.org/rfc/rfc4512.html)
