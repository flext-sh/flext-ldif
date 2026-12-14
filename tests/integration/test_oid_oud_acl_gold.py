"""OID→OUD ACL migration through the public pipeline, against expected outputs.

Each scenario copies an OID ACL input fixture into an input directory and runs
``FlextLdif().migration_pipeline`` (oid→oud) with the ACL phase output
options: hierarchical entry order and ``changetype: modify`` / ``replace:
aci`` records. The written output file must equal the expected output byte
for byte; the expected file keeps one provenance line, which the comparison
drops. The inputs derive from devops-oud-iac fixtures (their provenance lines
record the source and any amendment). The expected outputs are flext-ldif's
own conversion under the OID-measured rules
(``docs/specs/oid-oud-acl-conversion.md``): a regression pin of the emitted
ACIs, not evidence of OID equivalence, which only the measurement on the real
servers gives.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import flext_infra

import flext_ldif
import tests
from tests import c

if TYPE_CHECKING:
    from typing import ClassVar


if TYPE_CHECKING:
    from pathlib import Path


class TestsFlextLdifOidOudAclGold:
    """Expected-output parity of the public oid→oud migration for ACL entries."""

    GOLD_DIR: ClassVar[Path] = c.Tests.FIXTURES_DIR / "oid" / "acl_gold"
    OUTPUT_NAME: ClassVar[str] = "acls.ldif"

    @flext_infra.FlextInfraTestRunner.nodes.mark.parametrize(
        ("input_name", "gold_name", "base_dn"),
        [
            flext_infra.FlextInfraTestRunner.nodes.param(
                "acl_synth_input.ldif",
                "acl_synth_gold.ldif",
                "dc=ctbc",
                id="synth",
            ),
            flext_infra.FlextInfraTestRunner.nodes.param(
                "aci_dump_input.ldif",
                "aci_dump_gold.ldif",
                "dc=example,dc=invalid",
                id="aci-dump",
                marks=flext_infra.FlextInfraTestRunner.nodes.mark.slow,
            ),
        ],
    )
    def test_migrated_acl_file_equals_gold(
        self,
        tmp_path: Path,
        input_name: str,
        gold_name: str,
        base_dn: str,
    ) -> None:
        """The written ACL file matches the expected output byte for byte."""
        input_dir = tmp_path / "input"
        output_dir = tmp_path / "output"
        input_dir.mkdir()
        output_dir.mkdir()
        (input_dir / input_name).write_bytes((self.GOLD_DIR / input_name).read_bytes())

        migrated = tests.tm.ok(
            flext_ldif
            .FlextLdif()
            .migration_pipeline(
                input_dir=input_dir,
                output_dir=output_dir,
                settings=tests.m.Ldif.TransformConfig.servers(
                    source_server=c.Tests.OID,
                    target_server=c.Tests.OUD,
                    base_dn=base_dn,
                ),
                options=tests.m.Ldif.MigrateOptions(
                    output_filename=self.OUTPUT_NAME,
                    sort_entries_hierarchically=True,
                    format_options=tests.m.Ldif.WriteFormatOptions(
                        fold_long_lines=False,
                        ldif_changetype=c.Ldif.ChangeType.MODIFY,
                        ldif_modify_operation=c.Ldif.ChangeOperation.REPLACE,
                    ),
                ),
            )
            .execute(),
        )

        gold_lines = (self.GOLD_DIR / gold_name).read_bytes().split(b"\n")[1:]
        tests.tm.that(migrated.output_files, eq=[str(output_dir / self.OUTPUT_NAME)])
        tests.tm.that(
            (output_dir / self.OUTPUT_NAME).read_bytes().split(b"\n"),
            eq=gold_lines,
        )
