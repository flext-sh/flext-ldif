# Getting Started with FLEXT-LDIF

<!-- TOC START -->

- [Prerequisites](#prerequisites)
  - [System Requirements](#system-requirements)
  - [FLEXT Ecosystem Dependencies](#flext-ecosystem-dependencies)
- [Installation](#installation)
  - [Development Installation](#development-installation)
  - [Development Commands](#development-commands)
- [First Steps](#first-steps)
  - [Basic LDIF Processing](#basic-ldif-processing)
  - [File Operations](#file-operations)
- [Configuration](#configuration)
  - [Basic Configuration](#basic-configuration)
  - [Advanced Configuration](#advanced-configuration)
- [Command Line Interface](#command-line-interface)
  - [CLI Installation and Usage](#cli-installation-and-usage)
  - [CLI Help](#cli-help)
- [Common Use Cases](#common-use-cases)
  - [Generic Schema Parsing with Server Servers](#generic-schema-parsing-with-server-servers)
  - [Generic Entry Migration Between Servers](#generic-entry-migration-between-servers)
  - [Working with Multiple Server Types](#working-with-multiple-server-types)
  - [Data Validation and Cleaning](#data-validation-and-cleaning)
- [Troubleshooting](#troubleshooting)
  - [Common Issues](#common-issues)
  - [Getting Help](#getting-help)
- [Next Steps](#next-steps)
- [Related Documentation](#related-documentation)

<!-- TOC END -->

**Version**: 0.12.0-dev | **Updated**: October 10, 2025

This guide provides step-by-step instructions for installing and using FLEXT-LDIF, an
RFC 2849/4512 compliant LDIF processing library with server-specific servers for the
FLEXT ecosystem.

## Prerequisites

### System Requirements

- Python version and managed tools provisioned by `make setup`
- Git for source code access
- Sufficient memory for LDIF processing (recommended 4GB+ for files >50MB)

### FLEXT Ecosystem Dependencies

FLEXT-LDIF integrates with the broader FLEXT ecosystem:

- **[flext-core](https://github.com/flext-sh/flext/tree/0.12.0-dev/flext-core/README.md)**:
  Foundation library providing r, FlextContainer, and logging patterns
- **Workspace toolchain**: Dependency and virtual environment management through
  `make setup`

## Installation

### Development Installation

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

## First Steps

### Basic LDIF Processing

Create your first LDIF processing script:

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

from flext_ldif import ldif

# Initialize the LDIF API
api = ldif()

# Sample LDIF content
sample_ldif = """dn: cn=John Doe,ou=People,dc=example,dc=com
cn: John Doe
sn: Doe
objectClass: person
objectClass: organizationalPerson
mail: john.doe@example.com

dn: cn=Administrators,ou=Groups,dc=example,dc=com
cn: Administrators
objectClass: groupOfNames
member: cn=John Doe,ou=People,dc=example,dc=com
"""

# Parse LDIF content using r patterns
result = api.parse_string(sample_ldif)
if result.success:
    entries = result.unwrap().entries
    print(f"Successfully parsed {len(entries)} LDIF entries")

    # Display entry information
    for entry in entries:
        print(f"DN: {entry.dn}")
        print(f"Attributes: {list(entry.attributes.keys())}")
        print("---")
else:
    print(f"Parse failed: {result.error}")
```

### File Operations

Process LDIF files with error handling:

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

from pathlib import Path

from flext_ldif import ldif

api = ldif()

# Prepare a sample LDIF file
ldif_path = Path("directory.ldif")
sample_ldif = (
    "dn: cn=John Doe,ou=People,dc=example,dc=com\ncn: John Doe\nobjectClass: person\n"
)
ldif_path.write_text(sample_ldif, encoding="utf-8")

# Parse LDIF file
result = api.parse_string(ldif_path.read_text(encoding="utf-8"))

if result.success:
    entries = result.unwrap().entries

    # Validate entries
    validation_result = api.validate_entries(entries)
    if validation_result.success:
        print("All entries are valid")

        # Write to new file
        output_path = Path("processed_directory.ldif")
        write_result = api.write_ldif_file(entries, output_path)
        if write_result.success:
            print(f"Successfully wrote {len(entries)} entries to {output_path}")
    else:
        print(f"Validation failed: {validation_result.error}")
else:
    print(f"Failed to parse {ldif_path}: {result.error}")
```

## Configuration

### Basic Configuration

Configure LDIF processing behavior:

```python
from flext_ldif import FlextLdifSettings, ldif

# Create configuration
settings = FlextLdifSettings(
    ldif_max_entries=10000,  # Limit number of entries processed
    ldif_strict_validation=True,  # Enable strict RFC 2849 validation
    ldif_ignore_unknown_attributes=False,  # Process all attributes
    ldif_encoding="utf-8",  # Character encoding
)

# Initialize API with configuration
api = ldif(settings=settings)
```

### Advanced Configuration

Access additional configuration options:

from flext_ldif import FlextLdifSettings, u

## Get global configuration

settings = FlextLdifSettings()

## Access configuration settings

u.Cli.print(f"Max entries: {settings.max_entries}")
u.Cli.print(f"Strict validation: {settings.strict_validation}")

### Command Line Interface

#### CLI Installation and Usage

FLEXT-LDIF provides a command-line interface for common operations:

```bash
# Parse and validate LDIF file
python -m flext_ldif parse directory.ldif

# Get statistics about LDIF file
python -m flext_ldif analyze directory.ldif

# Filter entries by type
python -m flext_ldif filter --type person directory.ldif
```

#### CLI Help

```bash
# Get help for all commands
python -m flext_ldif --help

# Get help for specific command
python -m flext_ldif parse --help
```

### Common Use Cases

#### Generic Schema Parsing with Server Servers

Parse LDAP schema files with automatic server-specific handling:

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

from pathlib import Path

from flext_ldif import FlextLdif

# Write a sample LDIF schema file
schema_path = Path("oid_schema.ldif")
sample_schema = "dn: cn=example,dc=example,dc=com\nobjectClass: top\n"
schema_path.write_text(sample_schema, encoding="utf-8")

# Initialize parser and parse the sample schema
parser = FlextLdif()
result = parser.parse_ldif_file(schema_path)

if result.success:
    schema_data = result.unwrap().entries
    print(f"Parsed schema entries: {len(schema_data)}")

# Works with any LDAP server - OpenLDAP, OUD, AD, etc.
```

#### Generic Entry Migration Between Servers

Migrate entries between different LDAP servers using generic transformation:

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

from pathlib import Path

from flext_ldif import FlextLdifMigrationPipeline

# Initialize migration pipeline with source and target servers
pipeline = FlextLdifMigrationPipeline(
    input_dir=Path("source_ldifs"),
    output_dir=Path("target_ldifs"),
    source_server_type="oid",  # Source: Oracle Internet Directory
    target_server_type="oud",  # Target: Oracle Unified Directory
)

# Execute generic transformation: OID → RFC → OUD
result = pipeline.execute()
if result.success:
    migration_data = result.unwrap()
    print("Migration completed successfully")
    print(f"Entries migrated: {migration_data.get('entries_migrated', 0)}")
    print(f"Schema files: {migration_data.get('schema_files', [])}")

# Generic transformation pipeline:
# 1. Source servers normalize entries to RFC format
# 2. Target servers transform from RFC to target format
# 3. Works with ANY server combination (even unknown servers)
```

#### Working with Multiple Server Types

Handle entries from different LDAP servers in the same workflow:

```python
from flext_ldif import ServerRegistryService

# Initialize registry once
server_registry = ServerRegistryService()

# Get servers for different servers
openldap = server_registry.get_entrys("openldap")
oid = server_registry.get_entrys("oid")
ouds = server_registry.get_entrys("oud")

# Each server knows how to handle server-specific extensions
# All servers follow the same Protocol interface
# Servers are tried in priority order (lower number = higher priority)
```

#### Data Validation and Cleaning

Validate and clean LDIF data:

```python
from flext_ldif import FlextLdifSettings, ldif

ldif_content = """dn: cn=test,dc=example,dc=com
objectClass: inetOrgPerson
cn: test"""

settings = FlextLdifSettings(ldif_strict_validation=True)
api = ldif(settings=settings)

# Parse with strict validation
result = api.parse_string(ldif_content)
if result.success:
    entries = result.unwrap().entries

    # Validate all entries
    validation_result = api.validate_entries(entries)
    if validation_result.failure:
        print(f"Validation issues found: {validation_result.error}")
    else:
        report = validation_result.unwrap()
        # Continue processing valid entries
        print(
            f"Processing {report.valid_entries} valid entries "
            f"out of {report.total_entries} total entries",
        )
```

### Troubleshooting

#### Common Issues

**Memory Issues with Large Files**:

- Current version loads entire LDIF into memory
- For files >100MB, consider processing in smaller chunks
- Monitor memory usage during processing

**Parse Errors**:

- Verify LDIF format compliance (RFC 2849)
- Check character encoding (UTF-8 recommended)
- Enable debug logging for detailed error information

**Type Checking Issues**:

- Ensure the `make setup` toolchain is active
- Verify all dependencies are properly installed
- Run `make check` from the workspace root to identify type errors

#### Getting Help

- **Documentation**: Complete documentation
- **API Reference**: API documentation
- **Examples**: Usage examples
- **Issues**: [GitHub Issues](https://github.com/flext-sh/flext-ldif/issues)

### Next Steps

Once you have FLEXT-LDIF installed and working:

1. **Architecture**: Understand the service-oriented design
1. **API Reference**: Explore all available operations
1. **Examples**: See practical usage patterns
1. **Integration**: Learn about FLEXT ecosystem integration

### Related Documentation

**Within Project**:

- Architecture - Service-oriented design and RFC-first approach
- API Reference - Complete API documentation
- Configuration - Settings and environment management
- Development - Contributing and workflows
- Integration Guide - FLEXT ecosystem integration

**Across Projects**:

- [flext-core Foundation](https://github.com/flext-sh/flext/tree/0.12.0-dev/flext-core/docs/guides/railway-oriented-programming.md) -
  Railway-oriented programming patterns
- [flext-ldap Integration](https://github.com/flext-sh/flext/tree/0.12.0-dev/flext-ldap/docs/guides/integration.md) -
  LDAP operations integration

**External Resources**:

- [PEP 257 - Docstring Conventions](https://peps.python.org/pep-0257/)
- [Google Python Style Guide](https://google.github.io/styleguide/pyguide.html)

---

This getting started guide provides the foundation for using FLEXT-LDIF effectively
within the FLEXT ecosystem while maintaining software development practices.
