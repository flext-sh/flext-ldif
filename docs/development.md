# FLEXT-LDIF Development Guide

<!-- Revision 2026-12-01.2; Marlon Costa <marlon.costa@datacosmos.com.br>; Datacosmos. -->

<!-- TOC START -->

- [Development Environment Setup](#development-environment-setup)
  - [Prerequisites](#prerequisites)
  - [Initial Setup](#initial-setup)
  - [Development Commands](#development-commands)
- [LDIF Processing Architecture](#ldif-processing-architecture)
  - [Current Implementation (v0.12.0-dev)](#current-implementation-v0120-dev)
  - [LDIF-Specific Development Patterns](#ldif-specific-development-patterns)
  - [Memory-Conscious Processing](#memory-conscious-processing)
  - [Testing LDIF Functionality](#testing-ldif-functionality)
  - [Memory Usage Testing](#memory-usage-testing)
  - [Performance Considerations](#performance-considerations)
  - [Contributing Guidelines](#contributing-guidelines)
  - [Common LDIF Development Issues](#common-ldif-development-issues)
  - [Integration with FLEXT Ecosystem](#integration-with-flext-ecosystem)

<!-- TOC END -->

**Version**: 0.12.0-dev | **Updated**: December 1, 2026

This guide covers LDIF-specific development workflows and technical considerations for
contributing to FLEXT-LDIF.

## Development Environment Setup

### Prerequisites

- Python version and managed tools provisioned by `make setup`
- Understanding of LDIF format (RFC 2849)
- Familiarity with FLEXT ecosystem patterns (see
  [flext-core documentation](https://github.com/flext-sh/flext/tree/0.12.0-dev/flext-core/README.md))

### Initial Setup

```bash
# Run from the active workspace root
make setup
ai-hub run -- make tests
```

### Development Commands

Run the canonical lifecycle from the active workspace root, not this member directory:

```bash
make setup
ai-hub run -- make check
ai-hub run -- make mod
ai-hub run -- make check
ai-hub run -- make check
ai-hub run -- make check
ai-hub run -- make check
ai-hub run -- make check
ai-hub run -- make tests
ai-hub run -- make build
```

The workspace dispatcher owns the environment, test selection, retained Testmon cache,
and coverage configuration. Do not append paths, pytest flags, or project selectors to
standard verbs. See [Make commands](guides/make-commands.md) for the current contract.

## LDIF Processing Architecture

### Current Implementation (v0.12.0-dev)

FLEXT-LDIF uses a custom LDIF parser implementation with the following characteristics:

```python
from __future__ import annotations

from collections.abc import Iterator

from flext_ldif import t


# Current implementation approach
class _ParserHelper:
    """Custom LDIF parser - loads entire files into memory."""

    def __init__(self, content: str) -> None:
        self._content = content
        self._lines = content.splitlines()  # Loads all lines into memory

    def parse(self) -> Iterator[tuple[str, t.MappingKV[str, list[str]]]]:
        """Parse LDIF content and yield (dn, attributes) tuples."""
        # Process all lines already in memory
```

**Memory Characteristics**:

- Loads entire LDIF file into memory during processing
- Memory usage scales linearly with file size
- Suitable for files under 100MB
- No streaming support for large files

### LDIF-Specific Development Patterns

#### Working with LDIF Entries

```python
from pathlib import Path

from flext_ldif import ldif

# Entry creation through the facade
entry = ldif.create_entry(
    "cn=user,ou=people,dc=example,dc=com",
    {"cn": ["user"], "mail": ["user@example.com"]},
    ["person", "organizationalPerson"],
).unwrap()

# For small files (< 100MB)
result = ldif.parse_ldif_file(Path("small_directory.ldif"))

# For larger files, consider external tools
# grep "objectClass: person" large_directory.ldif | processing...
```

##### LDIF Validation Patterns

```python
from __future__ import annotations

from collections.abc import Sequence

from flext_ldif import p, r, u


# LDIF-specific validation
def validate_ldif_structure(
    entries: Sequence[p.Ldif.Entry],
) -> p.Result[bool]:
    """Validate LDIF entries for common issues."""
    for entry in entries:
        # Check DN format
        if not entry.dn_str:
            return r[bool].fail("Empty DN found")

        # Check required attributes
        if not u.Ldif.resolve_objectclass_names(entry):
            return r[bool].fail(f"Missing objectClass in {entry.dn_str}")

    return r[bool].ok(value=True)
```

### Memory-Conscious Processing

```bash
# For large LDIF files, consider external processing
# Extract specific object classes
grep "^objectClass: person" large.ldif > persons.ldif

# Count entries without loading into memory
grep -c "^dn:" large.ldif

# Process in chunks using external tools
split -l 10000 large.ldif chunk_
for chunk in chunk_*; do
    ai-hub run -- python process_ldif_chunk.py "$chunk"
done
```

### Testing LDIF Functionality

#### LDIF Test Data

```python
from __future__ import annotations

from flext_tests import tm

from flext_ldif import ldif


# Create test LDIF content
def create_test_ldif() -> str:
    """Create valid LDIF content for testing."""
    return """dn: cn=test,dc=example,dc=com
cn: test
objectClass: person
objectClass: organizationalPerson
mail: test@example.com

dn: cn=admin,dc=example,dc=com
cn: admin
objectClass: person
description: Administrator account
"""


# Test parsing with various LDIF formats
def test_ldif_parsing() -> None:
    api = ldif()
    result = api.parse_string(create_test_ldif())
    tm.ok(result.success)
    entries = result.unwrap().entries
    tm.that(len(entries), eq=2)
```

### Memory Usage Testing

Pass the fixture and its measured peak-allocation budget to this assertion helper.
It checks Python allocations traced by `tracemalloc`; it does not measure process RSS.

```python
from __future__ import annotations

import pathlib
import tracemalloc

from flext_tests import tm

from flext_ldif import ldif


def assert_parse_memory(path: pathlib.Path, max_peak_bytes: int) -> None:
    """Require successful parsing within the fixture's memory budget."""
    tracemalloc.start()
    try:
        result = ldif.parse_ldif_file(path)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    tm.ok(result.success)
    tm.ok(peak <= max_peak_bytes)
    print(f"Peak parse memory: {peak} bytes for {path.stat().st_size} bytes of LDIF")
```

### Performance Considerations

#### Current Limitations

1. **Memory Usage**: Entire file loaded into memory
1. **Single-threaded**: No parallel processing
1. **No Progress Reporting**: Long operations provide no feedback
1. **No Streaming**: Cannot process files larger than available memory

#### Performance Guidelines

Parse files that fit in memory directly; split larger exports on record
boundaries with external tools (`grep -c "^dn:"` counts records) and parse the
parts.

### Contributing Guidelines

#### LDIF-Specific Code Review

When reviewing LDIF-related code, check for:

1. **Memory Efficiency**: Does the code load unnecessary data into memory?
1. **LDIF Compliance**: Does the parsing follow RFC 2849 standards?
1. **Error Handling**: Are LDIF format errors handled appropriately?
1. **Test Coverage**: Are LDIF edge cases tested?

#### Future Development Priorities

1. **Streaming Parser**: Replace custom parser with streaming approach
1. **Memory Monitoring**: Add memory usage tracking and warnings
1. **External Library Integration**: Evaluate ldap3 for streaming capabilities
1. **Performance Testing**: Establish benchmarks for different file sizes

### Common LDIF Development Issues

#### LDIF Format Edge Cases

```python
# Handle continuation lines
ldif_with_continuation = """dn: cn=long name that spans multiple lines,
 ou=people,dc=example,dc=com
cn: long name that spans multiple lines
"""

# Handle base64 encoded values
ldif_with_base64 = """dn: cn=user,dc=example,dc=com
cn:: dXNlcg==
"""

# Handle URL references (if enabled)
ldif_with_url = """dn: cn=user,dc=example,dc=com
photo:< file:///path/to/photo.jpg
"""
```

#### Memory Debugging

```bash
# Monitor memory usage during development
ai-hub run -- python -m memory_profiler ldif_script.py

# Use line profiler for detailed analysis
kernprof -l -v ldif_script.py

# Monitor with system tools
top -p $(pgrep -f python)
```

### Integration with FLEXT Ecosystem

For FLEXT ecosystem integration patterns, see
[flext-core documentation](https://github.com/flext-sh/flext/tree/0.12.0-dev/flext-core/AGENTS.md).
FLEXT-LDIF follows standard patterns for:

- r error handling
- FlextContainer dependency injection
- s architecture
- Type safety with Pydantic v2

Focus on LDIF-specific concerns:

- LDIF format validation
- Memory-efficient processing
- RFC 2849 compliance
- Directory data transformation

---

**Development Focus**: LDIF processing efficiency, memory optimization, and RFC 2849
compliance within FLEXT ecosystem patterns.
