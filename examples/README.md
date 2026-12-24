# FLEXT-LDIF Examples

<!-- TOC START -->

- [Usage](#usage)
- [Examples](#examples)
- [Public API used here](#public-api-used-here)
- [LDIF files](#ldif-files)
- [Adding an example](#adding-an-example)

<!-- TOC END -->

These examples show how to use the flext-ldif library through its public facade, `ldif`.
Each module holds one subject. The docstrings describe its functions.

## Usage

`ldif` is ready to use. Every operation returns a result, so check `success` before
reading the value.

```python
from flext_ldif import ldif

result = ldif.parse_string("dn: cn=test,dc=example,dc=com\ncn: test\n")

if result.success:
    entries = result.unwrap().entries
else:
    error = result.error
```

## Examples

The table goes from the basic operations to complete workflows.

| Module                         | Subject                                                        |
| ------------------------------ | -------------------------------------------------------------- |
| `basic_usage.py`               | Detect the server type, then parse, validate and write entries |
| `entry_operations.py`          | Build, filter and validate entries                             |
| `validation_analysis.py`       | Validate entries and summarize the errors                      |
| `server_migration.py`          | Migrate between servers and compare how each one parses        |
| `schema_building.py`           | Build schema entries                                           |
| `schema_validation.py`         | Validate entries and count the errors by category              |
| `schema_migration.py`          | Migrate legacy entries, with validation before and after       |
| `schema_batches.py`            | Validate schema entries in batches                             |
| `schema_pipeline.py`           | Chain entry building and validation                            |
| `acl_processing.py`            | Extract, parse and evaluate ACLs                               |
| `advanced_processing.py`       | Process batches and use the DN, text, time and file utilities  |
| `complete_workflow.py`         | Combine parsing, migration, schema and ACL workflows           |
| `demo_structured_migration.py` | Run a structured migration that writes six output files        |

## Public API used here

| Operation                        | Purpose                               |
| -------------------------------- | ------------------------------------- |
| `ldif.parse_ldif()`              | Parse LDIF text or a file             |
| `ldif.validate_entries()`        | Validate a batch of entries           |
| `ldif.write()`                   | Write entries to a response           |
| `ldif.write_ldif_file()`         | Write entries to a file               |
| `ldif.detect_server_type()`      | Identify the server that wrote a file |
| `ldif.migrate()`                 | Migrate entries between servers       |
| `ldif.extract_acls_from_entry()` | Extract the ACLs of one entry         |

## LDIF files

- `directory.ldif`: directory entries
- `oid_schema.ldif`: an OID schema
- `workflow_source/`, `workflow_target/` and `workflow_output.ldif`: input and output of
  `complete_workflow.py`

## Adding an example

- Use only the public facade.
- Keep one subject and one top-level class per module.
- Handle the failure of every result.
- Describe each function in its docstring.
