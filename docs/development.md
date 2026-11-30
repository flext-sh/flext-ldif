# FLEXT-LDIF Development Guide

<!-- TOC START -->

- [Development Environment Setup](#development-environment-setup)
  - [Prerequisites](#prerequisites)
  - [Initial Setup](#initial-setup)
  - [Development Commands](#development-commands)
- [LDIF Processing Architecture](#ldif-processing-architecture)
  - [Current Implementation (v0.12.0-dev)](#current-implementation-v0120-dev)
  - [LDIF-Specific Development Patterns](#ldif-specific-development-patterns)
- [Testing LDIF Functionality](#testing-ldif-functionality)
  - [LDIF Test Data](#ldif-test-data)
  - [Memory Usage Testing](#memory-usage-testing)
- [Performance Considerations](#performance-considerations)
  - [Current Limitations](#current-limitations)
  - [Performance Guidelines](#performance-guidelines)
- [Contributing Guidelines](#contributing-guidelines)
  - [LDIF-Specific Code Review](#ldif-specific-code-review)
  - [Future Development Priorities](#future-development-priorities)
- [Common LDIF Development Issues](#common-ldif-development-issues)
  - [LDIF Format Edge Cases](#ldif-format-edge-cases)
  - [Memory Debugging](#memory-debugging)
- [Integration with FLEXT Ecosystem](#integration-with-flext-ecosystem)

<!-- TOC END -->

**Version**: 0.12.0-dev | **Updated**: April 14, 2026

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
make test
```

### Development Commands

Run the canonical lifecycle from the active workspace root, not this member directory:

```bash
make setup
make check
make mod
make check
make check
make check
make check
make check
make test
make build
```

The workspace dispatcher owns the environment, test selection, retained Testmon cache,
and coverage configuration. Do not append paths, pytest flags, or project selectors to
standard verbs. See [Make commands](guides/make-commands.md) for the current contract.

## LDIF Processing Architecture

### Current Implementation (v0.12.0-dev)

FLEXT-LDIF uses a custom LDIF parser implementation with the following characteristics:

from **future** import annotations
from flext_ldif import t

from collections.abc import Iterator

## Current implementation approach

class _ParserHelper:
"""Custom LDIF parser - loads entire files into memory."""

```text
def __init__(self, content: str) -> None:
    self._content = content
    self._lines = content.splitlines()  # Loads all lines into memory

def parse(self) -> Iterator[tuple[str, Mapping[str, list[str]]]]:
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
from flext_ldif import FlextLdifModels, ldif

# LDIF entry creation using Factory pattern
entry_data = {
    "dn": "cn=user,ou=people,dc=example,dc=com",
    "attributes": {
        "cn": ["user"],
        "objectClass": ["person", "organizationalPerson"],
        "mail": ["user@example.com"],
    },
}
entry = FlextLdifModels.Factory.create(entry_data)

# LDIF processing with memory awareness
api = ldif()

# For small files (< 100MB)
result = api.parse_file("small_directory.ldif")

# For larger files, consider external tools
# grep "objectClass: person" large_directory.ldif | processing...
```

##### LDIF Validation Patterns

from **future** import annotations

from flext_ldif import FlextLdifModels, p, r, t

## LDIF-specific validation

def validate_ldif_structure(
entries: Sequence[FlextLdifModels.Entry],
) -> p.Result[bool]:
"""Validate LDIF entries for common issues."""
for entry in entries: # Check DN format
if not entry.dn.value:
return r[bool].fail("Empty DN found")

```text
    # Check required attributes
    if "objectClass" not in entry.attributes.data:
        return r[bool].fail(f"Missing objectClass in {entry.dn.value}")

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
    python process_ldif_chunk.py "$chunk"
done
```

### Testing LDIF Functionality

#### LDIF Test Data

from **future** import annotations
from flext_ldif import ldif

## Create test LDIF content

def create_test_ldif() -> str:
"""Create valid LDIF content for testing."""
return """dn: cn=test,dc=example,dc=com
cn: test
objectClass: person
objectClass: organizationalPerson
mail: <test@example.com>

dn: cn=admin,dc=example,dc=com
cn: admin
objectClass: person
description: Administrator account
"""

## Test parsing with various LDIF formats

def test_ldif_parsing():
api = ldif()
result = api.parse_string(create_test_ldif())
tm.ok(result.success)
entries = result.unwrap()
tm.that(len(entries), eq=2)

### Memory Usage Testing

```python
from __future__ import annotations

from collections.abc import (
    Iterable,
    Iterator,
    Mapping,
    MutableMapping,
    MutableSequence,
    Sequence,
)

import os
import pathlib

import psutil
from flext_tests import tm

from flext_ldif import ldif


def test_memory_usage() -> None:
    """Monitor memory usage during LDIF processing."""
    process = psutil.Process(os.getpid())
    initial_memory = process.memory_info().rss

    api = ldif()
    result = api.parse_file("test_data.ldif")
    tm.ok(result.success)

    final_memory = process.memory_info().rss
    memory_increase = final_memory - initial_memory

    # Memory increase should be reasonable for file size
    file_size = pathlib.Path("test_data.ldif").stat().st_size
    assert memory_increase < file_size * 3  # Allow 3x overhead
```

### Performance Considerations

#### Current Limitations

1. **Memory Usage**: Entire file loaded into memory
1. **Single-threaded**: No parallel processing
1. **No Progress Reporting**: Long operations provide no feedback
1. **No Streaming**: Cannot process files larger than available memory

#### Performance Guidelines

```python
from __future__ import annotations

from collections.abc import (
    Iterable,
    Iterator,
    Mapping,
    MutableMapping,
    MutableSequence,
    Sequence,
)

import pathlib

from flext_ldif import ldif, m, p, r


# Good: Process small files directly
def process_small_ldif(file_path: str) -> p.Result[p.Dict]:
    """Process LDIF files under 100MB."""
    api = ldif()
    return api.parse_file(file_path)


# Consider: External tools for large files
def process_large_ldif(file_path: str) -> p.Result[p.Dict]:
    """Process large LDIF files using external tools."""
    # Use grep, awk, or other streaming tools
    # Then process results with FLEXT-LDIF


# Monitor: Memory usage for production systems
def process_with_monitoring(file_path: str) -> p.Result[p.Dict]:
    """Process LDIF with memory monitoring."""
    file_size = pathlib.Path(file_path).stat().st_size
    if file_size > 100 * 1024 * 1024:  # 100MB
        return r[p.Dict].fail("File too large for current implementation")

    return process_small_ldif(file_path)
```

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
python -m memory_profiler ldif_script.py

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
