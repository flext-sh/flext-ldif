"""OID ACL policy — typed evaluation levels and the per-ACI resolution.

Reads every OID ACL value with its origin attribute (``orclaci`` or
``orclentrylevelaci``) and carrier DN and builds what the OID evaluation
model needs (OID-30 §30.1.6; ``docs/specs/oid-oud-acl-conversion.md`` §2):

- R8: each by-clause subject becomes one OUD bind-rule leaf, or matches no
  session (a group without a security class, ``SuperUser`` E8,
  ``guidattr`` E4); anything else without a rule fails.
- R7: an ``AppendToAll`` clause joins every other ACI of its ACP.
- R6a: in one level the specific subjects that match a session decide before
  ``*``, and among them a denial beats a grant (measured on OID 12.2.1.4).
- R6b: ACIs of one level with an identical object string are one ACI.

Emission of the OUD ACIs lives in ``acl_render.py``.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import flext_ldif
from flext_ldif import p
from flext_ldif.servers import _oid
from flext_ldif.servers._oid import FlextLdifConstantsServersOid

if TYPE_CHECKING:
    from collections.abc import Sequence


class FlextLdifServersOidAclAssemble:
    """Build the typed OID policy levels the OUD ACI emitter consumes."""

    @staticmethod
    def _event(
        rule: str,
        detail: str,
        *,
        dn: str,
        level: str,
        index: int,
    ) -> p.Ldif.AclConversionEvent:
        """Return one operator-review event at its source ACL origin."""
        return flext_ldif.m.Ldif.AclConversionEvent(
            rule=rule,
            dn=dn,
            detail=detail,
            origin_level=level,
            origin_index=index,
        )

    @classmethod
    def _clause(
        cls,
        origin: tuple[str, str, int],
        position: int,
        subject: p.Ldif.OidAclSubject,
        directory: p.Ldif.AclDirectory,
        *,
        is_entry: bool,
    ) -> p.Result[tuple[p.Ldif.AclClause, tuple[p.Ldif.AclConversionEvent, ...]]]:
        """Convert one by-clause: its OUD subject and its OID rights.

        ``origin`` is the source value's carrier DN, attribute and position.
        A subject that matches no OUD session (E4 ``guidattr``) cannot keep a
        denial, so a ``guidattr`` clause that denies fails; a ``SuperUser``
        clause is the inherent exception E8 (the OUD account bypasses ACIs).
        An added-object constraint narrows an add grant only (R4d).

        Returns:
            The clause and its events, or the first failure.

        """
        dn, level, index = origin
        constants = FlextLdifConstantsServersOid
        result = flext_ldif.r[
            tuple[p.Ldif.AclClause, tuple[p.Ldif.AclConversionEvent, ...]]
        ]
        where = dn or "<root DSE>"
        leaf = _oid.FlextLdifServersOidAclToOud.subject_leaf(subject, directory)
        if leaf.failure:
            return result.fail(f"{where}: {leaf.error}")
        rights = _oid.FlextLdifServersOidAclToOud.resolve_permissions(
            subject.permissions,
            is_entry=is_entry,
        )
        if rights.failure:
            return result.fail(f"{where}: {rights.error}")
        bind_leaf, outcome = leaf.value
        allow, deny = rights.value.allow, rights.value.deny
        if bind_leaf is None and outcome == constants.AclRule.E4 and deny:
            return result.fail(
                f"{where}: E4: guidattr=({subject.value}) denies {sorted(deny)}; "
                "OUD cannot compare orclGUID with the bind identity, so the "
                "denial would be lost",
            )
        constraint = subject.added_object_constraint
        if constraint and constants.ACL_RIGHT_ADD not in allow:
            return result.fail(
                f"{where}: R4d: added_object_constraint={constraint!r} on a "
                "clause that does not grant add has no conversion rule",
            )
        if constraint:
            checked = _oid.FlextLdifServersOidAclToOud.validate_ldap_filter(constraint)
            if checked.failure:
                return result.fail(f"{where}: {checked.error}")
        events: tuple[p.Ldif.AclConversionEvent, ...] = ()
        if bind_leaf is None:
            events = (
                cls._event(
                    outcome,
                    f"clause {position} {subject.subject_type} "
                    f"{subject.value!r} matches no OUD session",
                    dn=dn,
                    level=level,
                    index=index,
                ),
            )
        elif bind_leaf.kind == constants.AclLeafKind.GROUPATTR:
            events = (
                cls._event(
                    outcome,
                    f"clause {position} groupattr=({subject.value}): OID honours "
                    "only the security groups the attribute names, OUD GROUPDN "
                    "honours every group; the spec records no exception for this "
                    "gap (operator review)",
                    dn=dn,
                    level=level,
                    index=index,
                ),
            )
        return result.ok((
            flext_ldif.m.Ldif.AclClause.model_validate({
                "index": position,
                "subject": subject,
                "leaf": bind_leaf,
                "outcome": "" if bind_leaf is not None else outcome,
                "allow": allow,
                "deny": deny,
            }),
            events,
        ))

    @classmethod
    def build_rule(
        cls,
        level: str,
        dn: str,
        value: str,
        index: int,
        directory: p.Ldif.AclDirectory,
    ) -> p.Result[tuple[p.Ldif.AclLevelRule, tuple[p.Ldif.AclConversionEvent, ...]]]:
        """Parse one OID ACL value and resolve its subjects and rights.

        Returns:
            The level rule with its events, or the first failure with its DN.

        """
        result = flext_ldif.r[
            tuple[p.Ldif.AclLevelRule, tuple[p.Ldif.AclConversionEvent, ...]]
        ]
        where = dn or "<root DSE>"
        parsed = _oid.FlextLdifServersOidAclConvert.parse_oid_acl_line(
            dn,
            f"{level}: {value}",
        )
        if parsed.failure:
            return result.fail(f"{where}: {parsed.error}")
        rule = parsed.value
        checked = _oid.FlextLdifServersOidAclToOud.check_attr_target(rule)
        if checked.failure:
            return result.fail(f"{where}: {checked.error}")
        target_filter: str | None = None
        if rule.target_filter is not None:
            validated = _oid.FlextLdifServersOidAclToOud.validate_ldap_filter(
                rule.target_filter,
            )
            if validated.failure:
                return result.fail(f"{where}: {validated.error}")
            target_filter = validated.value
        events: list[p.Ldif.AclConversionEvent] = []
        if rule.deny_group_override:
            events.append(
                cls._event(
                    FlextLdifConstantsServersOid.AclRule.E3,
                    "DenyGroupOverride also blocks the OID superuser; OUD "
                    "bypass-acl holders skip every ACI",
                    dn=dn,
                    level=level,
                    index=index,
                ),
            )
        is_entry = rule.target_type == flext_ldif.c.Ldif.AclTargetType.ENTRY
        clauses: list[p.Ldif.AclClause] = []
        for position, subject in enumerate(rule.subjects, 1):
            clause = cls._clause(
                (dn, level, index),
                position,
                subject,
                directory,
                is_entry=is_entry,
            )
            if clause.failure:
                return result.fail(clause.error or where)
            clauses.append(clause.value[0])
            events.extend(clause.value[1])
        return result.ok((
            flext_ldif.m.Ldif.AclLevelRule.model_validate({
                "level": level,
                "dn": dn,
                "key": _oid.FlextLdifServersOidAclToOud.dn_key(dn),
                "index": index,
                "rule": rule,
                "attrs": _oid.FlextLdifServersOidAclToOud.attr_set(rule),
                "target_filter": target_filter,
                "clauses": tuple(clauses),
            }),
            tuple(events),
        ))

    @staticmethod
    def append_to_all(
        rules: Sequence[p.Ldif.AclLevelRule],
    ) -> tuple[p.Ldif.AclLevelRule, ...]:
        """R7: append each ``AppendToAll`` clause to every other ACI of the level.

        Rights that do not exist for the host object kind are dropped from
        the appended clause; the ``AppendToAll`` ACI itself stays as written
        (OID-30 §30.1.4.1). Under R6a the clause position decides nothing.

        Returns:
            The level's rules with the appended clauses.

        """
        appended = [
            (rule.index, clause)
            for rule in rules
            if rule.rule.append_to_all
            for clause in rule.clauses
        ]
        if not appended:
            return tuple(rules)
        extended: list[p.Ldif.AclLevelRule] = []
        for rule in rules:
            universe = (
                flext_ldif.c.Ldif.ALL_ENTRY_PERMS
                if rule.attrs is None
                else flext_ldif.c.Ldif.ALL_ATTR_PERMS
            )
            extra = [
                clause.model_copy(
                    update={
                        "index": len(rule.clauses) + offset,
                        "allow": clause.allow & universe,
                        "deny": clause.deny & universe,
                    },
                )
                for offset, (_, clause) in enumerate(
                    (item for item in appended if item[0] != rule.index),
                    1,
                )
                if (clause.allow | clause.deny) & universe
            ]
            extended.append(
                rule.model_copy(update={"clauses": (*rule.clauses, *extra)})
                if extra
                else rule,
            )
        return tuple(extended)

    @classmethod
    def merge_identical_objects(
        cls,
        rules: Sequence[p.Ldif.AclLevelRule],
    ) -> tuple[tuple[p.Ldif.AclLevelRule, ...], tuple[p.Ldif.AclConversionEvent, ...]]:
        """R6b: ACIs of one level with an identical object string are one ACI.

        The object is the target, the filter and the object keywords (OID-30
        §30.1.6.3). The merged clauses keep source order; under R6a the order
        decides nothing, so the merge has a single result. Each merged value
        after the first emits no statement of its own: an R6b event at its
        origin names the position whose statements carry its clauses.

        Returns:
            The merged rules in source order and the R6b events.

        """
        groups: dict[tuple[str, str | None], list[p.Ldif.AclLevelRule]] = {}
        for rule in rules:
            attrs = (
                flext_ldif.c.Ldif.AclTargetType.ENTRY.value
                if rule.attrs is None
                else f"{rule.attrs.negated}:{sorted(rule.attrs.names)}"
            )
            identity = (
                f"{attrs} {rule.rule.deny_group_override} {rule.rule.append_to_all}"
            )
            groups.setdefault((identity, rule.target_filter), []).append(rule)
        merged: list[p.Ldif.AclLevelRule] = []
        events: list[p.Ldif.AclConversionEvent] = []
        for members in groups.values():
            if len(members) == 1:
                merged.append(members[0])
                continue
            clauses = [clause for member in members for clause in member.clauses]
            target = min(member.index for member in members)
            merged.append(
                members[0].model_copy(
                    update={
                        "index": target,
                        "clauses": tuple(
                            clause.model_copy(update={"index": position})
                            for position, clause in enumerate(clauses, 1)
                        ),
                    },
                ),
            )
            events.extend(
                cls._event(
                    FlextLdifConstantsServersOid.AclRule.R6B,
                    f"object identical to {member.level} position {target}: its "
                    "clauses join that ACI, whose statements carry origin_index "
                    f"{target}",
                    dn=member.dn,
                    level=member.level,
                    index=member.index,
                )
                for member in members
                if member.index != target
            )
        return (
            tuple(sorted(merged, key=lambda item: item.index)),
            tuple(sorted(events, key=lambda item: item.origin_index)),
        )

    @staticmethod
    def resolve(
        rule: p.Ldif.AclLevelRule,
    ) -> tuple[p.Ldif.AclResolution, ...]:
        """R6a: specific subjects decide before ``*``; a denial beats a grant.

        Measured on OID 12.2.1.4: when a specific subject matches the session,
        the level's ``*`` clauses are not consulted for any right; among the
        clauses that apply a denial wins in any order; a right they leave
        undecided falls to the next level. So a specific denial excludes
        nobody, a ``*`` denial excludes the specific subjects that do not deny
        the right, and a ``*`` grant excludes the specific subjects that leave
        the right undecided.

        Returns:
            The resolutions of the rule's clauses.

        """
        constants = FlextLdifConstantsServersOid
        anyone = {constants.AclLeafKind.ANYONE, constants.AclLeafKind.ALL}
        specific = [
            clause
            for clause in rule.clauses
            if clause.leaf is not None and clause.leaf.kind not in anyone
        ]
        resolutions: list[p.Ldif.AclResolution] = []
        for clause in rule.clauses:
            leaf = clause.leaf
            if leaf is None:
                continue
            star = leaf.kind in anyone
            for right in sorted(clause.allow | clause.deny):
                denied = right not in clause.allow
                excluded = (
                    tuple(
                        item.leaf
                        for item in specific
                        if item.leaf is not None
                        and right
                        not in (item.deny if denied else item.allow | item.deny)
                    )
                    if star
                    else ()
                )
                resolutions.append(
                    flext_ldif.m.Ldif.AclResolution.model_validate({
                        "clause": clause.index,
                        "right": right,
                        "effect": constants.AclEffect.DENY
                        if denied
                        else constants.AclEffect.ALLOW,
                        "leaf": leaf,
                        "excluded": excluded,
                        "added_object_constraint": (
                            clause.subject.added_object_constraint
                        ),
                    }),
                )
        return tuple(resolutions)


__all__: list[str] = ["FlextLdifServersOidAclAssemble"]
