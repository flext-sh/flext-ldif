# FLEXT-LDIF Ecosystem Integration

<!-- Revision 2026-12-01.1; Marlon Costa <marlon.costa@datacosmos.com.br>; Datacosmos. -->

<!-- TOC START -->

- [Processing With Results](#processing-with-results)
- [Directory Migration](#directory-migration)
- [Using LDIF Inside a Service](#using-ldif-inside-a-service)
- [Batch Processing](#batch-processing)
- [Performance Considerations](#performance-considerations)
- [Rejection Comments](#rejection-comments)

<!-- TOC END -->

**Version**: 0.12.0-dev | **Updated**: December 1, 2026

LDIF-specific integration patterns for using FLEXT-LDIF within the FLEXT ecosystem.
For general FLEXT patterns, see
[flext-core documentation](https://github.com/flext-sh/flext/tree/0.12.0-dev/flext-core/README.md).
The full method list is in the [API Reference](../api-reference.md).

## Processing With Results

Parsing and validation return `p.Result` values. A completed validation can
contain an invalid report, so check `report.valid` before continuing:

```python
from __future__ import annotations

from flext_ldif import ldif, p, r


def count_valid_entries(content: str) -> p.Result[int]:
    """Parse, validate and count the entries of an LDIF document."""
    return ldif.parse_string(content).flat_map(
        lambda response: ldif.validate_entries(response).flat_map(
            lambda report: (
                r[int].ok(len(response.entries))
                if report.valid
                else r[int].fail("; ".join(report.errors))
            ),
        ),
    )
```

## Directory Migration

`migrate` converts a directory of LDIF files from one server dialect to another
through the RFC baseline (source → RFC → target):

```python
from __future__ import annotations

from pathlib import Path

from flext_ldif import ldif, u

result = ldif.migrate(
    input_dir=Path("oid_export"),
    output_dir=Path("oud_import"),
    source_server="oid",
    target_server="oud",
)
if result.success:
    u.Cli.formatters_print(f"Wrote {len(result.unwrap().output_files)} files")
else:
    u.Cli.formatters_print(f"Migration failed: {result.error}")
```

## Using LDIF Inside a Service

Bind settings once at the boundary and keep the configured facade copy; the
service then only orchestrates facade calls:

```python
from __future__ import annotations

from pathlib import Path

from flext_ldif import ldif, p, r


class DirectoryExportReader:
    """Read directory exports with strict validation."""

    def __init__(self, settings: p.Ldif.Settings) -> None:
        self._ldif = ldif(settings=settings)

    def read(self, path: Path) -> p.Result[p.Ldif.ParseResponse]:
        return self._ldif.parse_ldif_file(path).flat_map(
            lambda response: self._ldif.validate_entries(response).flat_map(
                lambda report: (
                    r[p.Ldif.ParseResponse].ok(response)
                    if report.valid
                    else r[p.Ldif.ParseResponse].fail("; ".join(report.errors))
                ),
            ),
        )
```

## Batch Processing

Process each file on its own result, so one bad file does not hide the others:

```python
from __future__ import annotations

from pathlib import Path

from flext_ldif import ldif, u

for path in sorted(Path("exports").glob("*.ldif")):
    stats = ldif.parse_ldif_file(path).flat_map(ldif.calculate_for_entries)
    if stats.success:
        u.Cli.formatters_print(f"{path.name}: {stats.unwrap().total_entries} entries")
    else:
        u.Cli.formatters_print(f"{path.name}: {stats.error}")
```

## Performance Considerations

- The parser loads the whole file into memory; size the host for the largest export.
- Processing is single-threaded and reports no progress.
- For exports larger than memory, split them on record boundaries with external
  tools and process the parts.

## Rejection Comments

`WriteFormatOptions(write_rejection_reasons=True)` writes recorded rejection categories
and reasons as LDIF comments. Each line of a multiline reason is commented separately,
so metadata cannot introduce active LDAP attributes or entries. The option is disabled
by default; disabled output retains the same entry content. Updating categorization
metadata preserves an earlier rejection and initializes statistics when needed.
