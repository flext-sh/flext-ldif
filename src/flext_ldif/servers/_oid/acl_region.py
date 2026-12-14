"""OID ACL policy index and the R5 denial region placement.

Indexes the typed OID policy by evaluation level (OID-30 §30.1.6: the
entry's ``orclEntryLevelACI``, then each ACP up to the root DSE) and places
each OUD ``deny`` so that the levels OID evaluates first still decide inside
their region (``docs/specs/oid-oud-acl-conversion.md``, R5 region):

- a nearer grant whose subject no farther ACP grants is excluded from the
  whole denial (global exclusion);
- the anchor's own entry-level ACI splits the scope (``base`` and
  ``subordinate``; for add, ``onelevel`` and ``target="*,*,P"``);
- an entry-level ACI below leaves through ``(!(entryDN=V))`` and gets its
  own ``base`` denial; an ACP below leaves through ``target!=`` and the
  denial is placed again inside it;
- two or more sibling ACP subtrees split the denial over the current
  children of the anchor read from the injected directory (E11, operator
  decision "Split by child").

The forms were measured on OUD 14.1.2.1 (phase D); any other overlap fails.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import override

import flext_ldif
from flext_ldif import m, p
from flext_ldif.servers import _oid
from flext_ldif.servers._oid import (
    FlextLdifServersOidAclScope,
    FlextLdifServersOidAclToOud,
)


class FlextLdifServersOidAclRegion(FlextLdifServersOidAclScope):  # ruff: ignore[too-many-public-methods] - ACL region aggregates many public policy methods
    """The indexed OID policy and the placement of its OUD denials."""

    def __init__(
        self,
        rules: Sequence[p.Ldif.AclLevelRule],
        *,
        suffix: str,
        directory: p.Ldif.AclDirectory,
    ) -> None:
        """Index the policy by level and resolve every ACI once (R6a)."""
        self._suffix = suffix
        self._directory = directory
        self._levels: dict[tuple[str, str], tuple[p.Ldif.AclLevelRule, ...]] = {}
        self._dns: dict[str, str] = {}
        self._resolutions: dict[
            tuple[str, str, int],
            tuple[p.Ldif.AclResolution, ...],
        ] = {}
        self.events: list[p.Ldif.AclConversionEvent] = []
        for rule in rules:
            index = (rule.key, rule.level)
            self._levels[index] = (*self._levels.get(index, ()), rule)
            self._dns.setdefault(rule.key, rule.dn)
            self._resolutions[rule.key, rule.level, rule.index] = (
                _oid.FlextLdifServersOidAclAssemble.resolve(rule)
            )
        self._keys = sorted(
            {rule.key for rule in rules},
            key=lambda key: (key.count(","), key),
        )

    @staticmethod
    @override
    def every_attribute() -> p.Ldif.AclAttrSet:
        """Return ``targetattr="*"`` as the negated empty set."""
        return m.Ldif.AclAttrSet(names=frozenset(), negated=True)

    @staticmethod
    @override
    def intersect(
        left: p.Ldif.AclAttrSet, right: p.Ldif.AclAttrSet
    ) -> p.Ldif.AclAttrSet:
        """Return the intersection of two attribute sets."""
        if left.negated and right.negated:
            return m.Ldif.AclAttrSet(names=left.names | right.names, negated=True)
        if left.negated:
            return m.Ldif.AclAttrSet(names=right.names - left.names)
        if right.negated:
            return m.Ldif.AclAttrSet(names=left.names - right.names)
        return m.Ldif.AclAttrSet(names=left.names & right.names)

    @classmethod
    @override
    def overlaps(cls, left: p.Ldif.AclAttrSet, right: p.Ldif.AclAttrSet) -> bool:
        """Return whether two attribute sets share an attribute."""
        both = cls.intersect(left, right)
        return both.negated or bool(both.names)

    @classmethod
    @override
    def contains(cls, outer: p.Ldif.AclAttrSet, inner: p.Ldif.AclAttrSet) -> bool:
        """Return whether ``outer`` holds every attribute of ``inner``."""
        return cls.intersect(outer, inner) == inner

    def rules_at(self, key: str, level: str) -> tuple[p.Ldif.AclLevelRule, ...]:
        """Return the rules of one evaluation level in source order."""
        return self._levels.get((key, level), ())

    def resolutions(
        self,
        rule: p.Ldif.AclLevelRule,
    ) -> tuple[p.Ldif.AclResolution, ...]:
        """Return the R6a decisions of one rule."""
        return self._resolutions[rule.key, rule.level, rule.index]

    def grants(self, rule: p.Ldif.AclLevelRule, right: str) -> list[p.Ldif.AclBindLeaf]:
        """Return the subjects one rule grants one OID right to."""
        allow = _oid.FlextLdifConstantsServersOid.AclEffect.ALLOW
        return [
            item.leaf
            for item in self.resolutions(rule)
            if item.right == right and item.effect == allow
        ]

    def leaves_out(self, rule: p.Ldif.AclLevelRule, right: str) -> bool:
        """Return whether a ``*`` grant of the rule leaves specific subjects out.

        Those subjects fall to the next level for the right (R6a), which no
        single grant leaf states.
        """
        allow = _oid.FlextLdifConstantsServersOid.AclEffect.ALLOW
        return any(
            item.right == right and item.effect == allow and item.excluded
            for item in self.resolutions(rule)
        )

    def effective_attrs(self, rule: p.Ldif.AclLevelRule) -> p.Result[p.Ldif.AclAttrSet]:
        """R6b: ``attr=(*)`` loses the attributes another ACI of the level names.

        Inside one ACP ``attr=(*)`` means every attribute except those another
        ACI of the ACP names (OID-30 §30.1.6.3). ``attr!=`` beside ``attr=(*)``
        at one level has no OUD form. Entry rules answer every attribute.

        Returns:
            The targetattr set, or the R6b failure.

        """
        every = self.every_attribute()
        if rule.attrs is None:
            return flext_ldif.r[p.Ldif.AclAttrSet].ok(every)
        if rule.attrs != every:
            return flext_ldif.r[p.Ldif.AclAttrSet].ok(rule.attrs)
        others = [
            other.attrs
            for other in self.rules_at(rule.key, rule.level)
            if other.attrs is not None and other.attrs != every
        ]
        if any(attrs.negated for attrs in others):
            return flext_ldif.r[p.Ldif.AclAttrSet].fail(
                f"R6b: {rule.dn} has attr!= and attr=(*) at one level; their "
                "precedence has no OUD form (OID-30 §30.1.6.3)",
            )
        named = frozenset().union(*(attrs.names for attrs in others))
        return flext_ldif.r[p.Ldif.AclAttrSet].ok(
            m.Ldif.AclAttrSet(names=named, negated=True)
        )

    def farther_acp_keys(self, rule: p.Ldif.AclLevelRule) -> list[str]:
        """Return the ACP keys evaluated after the rule's level, nearest first."""
        acp = flext_ldif.c.Ldif.AclConvertType.ORCLACI.value
        own = [rule.key] if rule.level != acp else []
        ancestors = [
            key
            for key in reversed(self._keys)
            if key != rule.key
            and FlextLdifServersOidAclToOud.is_ancestor_or_self(key, rule.key)
            and self.rules_at(key, acp)
        ]
        return [*own, *ancestors]

    def farther_rules(self, rule: p.Ldif.AclLevelRule) -> list[p.Ldif.AclLevelRule]:
        """Return the farther ACP rules of the same object kind, nearest first."""
        acp = flext_ldif.c.Ldif.AclConvertType.ORCLACI.value
        return [
            higher
            for key in self.farther_acp_keys(rule)
            for higher in self.rules_at(key, acp)
            if (higher.attrs is None) == (rule.attrs is None)
        ]

    @staticmethod
    @override
    def scope_depths(scope: str | None) -> tuple[int, int | None]:
        """Return the depth interval below the anchor a region scope covers."""
        scopes = _oid.FlextLdifConstantsServersOid.AclScope
        depths: dict[str | None, tuple[int, int | None]] = {
            scopes.DEPTH_TWO: (2, None),
            scopes.BASE: (0, 0),
            scopes.ONELEVEL: (1, 1),
            scopes.SUBORDINATE: (1, None),
        }
        return depths.get(scope, (0, None))

    @override
    @staticmethod
    def add_scope(level: str) -> str:
        """R4a: the OUD scope of add decided on the new entry, by level.

        Returns:
            The resulting ``str``.

        """
        constants = _oid.FlextLdifConstantsServersOid
        if level == flext_ldif.c.Ldif.AclConvertType.ORCLACI:
            return constants.ACL_ACP_ADD_SCOPE
        return constants.ACL_ENTRYLEVEL_ADD_SCOPE

    @classmethod
    @override
    def level_region(cls, level: str, right: str) -> str | None:
        """Return the OUD region one level decides for one OID right."""
        constants = _oid.FlextLdifConstantsServersOid
        if right == constants.ACL_RIGHT_ADD:
            return cls.add_scope(level)
        if level == flext_ldif.c.Ldif.AclConvertType.ORCLENTRYLEVELACI:
            return constants.AclScope.BASE
        return None

    @classmethod
    @override
    def intersects(
        cls,
        region: tuple[int, int | None],
        level_scope: str | None,
        depth: int,
    ) -> bool:
        """Return whether a level's region at ``depth`` meets the anchor's region."""
        low, high = region
        level_low, level_high = cls.scope_depths(level_scope)
        start = depth + level_low
        end = None if level_high is None else depth + level_high
        return (high is None or start <= high) and (end is None or end >= low)

    @staticmethod
    @override
    def simplify(bind: p.Ldif.AclBindRule) -> p.Ldif.AclBindRule | None:
        """Drop exclusions that cannot match; None when one covers the subject.

        Returns:
            The resulting ``m.Ldif.AclBindRule | None``.

        """
        to_oud = FlextLdifServersOidAclToOud
        if any(to_oud.covers(leaf, bind.include) for leaf in bind.exclude):
            return None
        kept: list[p.Ldif.AclBindLeaf] = []
        for leaf in bind.exclude:
            if to_oud.disjoint(leaf, bind.include) or any(
                to_oud.covers(other, leaf) for other in kept
            ):
                continue
            kept = [other for other in kept if not to_oud.covers(leaf, other)]
            kept.append(leaf)
        return m.Ldif.AclBindRule.model_validate({
            "include": bind.include,
            "exclude": tuple(kept),
        })

    @override
    def widen(
        self,
        decision: p.Ldif.AclDecision,
        extra: Sequence[p.Ldif.AclBindLeaf],
    ) -> p.Ldif.AclDecision | None:
        """Add exclusions to a decision; None when nothing is left.

        Returns:
            The resulting ``m.Ldif.AclDecision | None``.

        """
        bind = self.simplify(
            decision.bind.model_copy(
                update={"exclude": (*decision.bind.exclude, *extra)},
            ),
        )
        return None if bind is None else decision.model_copy(update={"bind": bind})

    def dn_of(self, key: str) -> str:
        """Return the DN as read for a key (directory first, then carriers)."""
        return self._directory.entries.get(key) or self._dns.get(key, key)

    def statement(
        self,
        decision: p.Ldif.AclDecision,
        region: p.Ldif.AclRegion,
    ) -> p.Ldif.AciStatement:
        """Assemble one OUD ACI statement for a decision at a placement.

        Returns:
            The resulting ``m.Ldif.AciStatement``.

        """
        constants = _oid.FlextLdifConstantsServersOid
        rule, form = decision.rule, decision.form
        scope, target = region.scope, region.target
        if scope == constants.AclScope.DEPTH_TWO:
            scope = None
            target = (
                f"{constants.OUD_TARGET_DEPTH_TWO_PREFIX}{self.dn_of(region.anchor)}"
            )
        return m.Ldif.AciStatement.model_validate({
            "dn": self.dn_of(region.anchor) if region.anchor else self._suffix,
            "effect": decision.resolution.effect,
            "rights": form.rights,
            "attrs": form.attrs,
            "targetfilter": form.targetfilter,
            "targetscope": scope,
            "target": target,
            "target_negated": region.target_negated and target == region.target,
            "bind": decision.bind,
            "rule": form.rule,
            "name": (
                f"{rule.level} {rule.index}.{decision.resolution.clause} {form.rule}"
            ),
            "origin_dn": rule.dn,
            "origin_index": rule.index,
            "origin_level": rule.level,
        })

    def nearer_grants(
        self,
        decision: p.Ldif.AclDecision,
        region: p.Ldif.AclRegion,
        handled: frozenset[tuple[str, str, int]] = frozenset(),
    ) -> p.Result[list[p.Ldif.AclNearerGrant]]:
        """Return the nearer levels' grants of the right inside the region.

        An entry-level denial decides first, so nothing is nearer to it. A
        rule in ``handled`` is already encoded in the decision's
        ``targetfilter`` by the filter split, so it is skipped.

        Returns:
            The conflicting grants, or the failure of a partial one.

        """
        result = flext_ldif.r[list[p.Ldif.AclNearerGrant]]
        found: list[p.Ldif.AclNearerGrant] = []
        if decision.rule.level == flext_ldif.c.Ldif.AclConvertType.ORCLENTRYLEVELACI:
            return result.ok(found)
        for key, level in self.nearer_levels(decision, region):
            for nearer in self.rules_at(key, level):
                if (nearer.key, nearer.level, nearer.index) in handled:
                    continue
                grant = self.conflicting(decision, nearer)
                if grant.failure:
                    return result.from_failure(grant)
                found.extend(
                    m.Ldif.AclNearerGrant.model_validate({
                        "key": key,
                        "level": level,
                        "leaf": leaf,
                        "target_filter": nearer.target_filter,
                    })
                    for leaf in grant.value
                )
        return result.ok(found)

    def attribute_parts(
        self,
        decision: p.Ldif.AclDecision,
        region: p.Ldif.AclRegion,
        handled: frozenset[tuple[str, str, int]] = frozenset(),
    ) -> list[p.Ldif.AclDecision]:
        """Split a denial's attributes where a nearer grant covers only part.

        Each part is then either inside or outside every nearer grant of the
        right, so the nearer level decides its own attributes and the denial
        stays whole on the others (R6b decides per attribute). A rule in
        ``handled`` is already encoded by the filter split, so it does not
        split the attributes again.

        Returns:
            The denial itself, or one denial per attribute part.

        """
        to_oud = FlextLdifServersOidAclToOud
        rule, bind = decision.rule, decision.bind
        if (
            rule.attrs is None
            or rule.level == flext_ldif.c.Ldif.AclConvertType.ORCLENTRYLEVELACI
        ):
            return [decision]
        parts = [decision.form.attrs]
        for key, level in self.nearer_levels(decision, region):
            for nearer in self.rules_at(key, level):
                if (nearer.key, nearer.level, nearer.index) in handled:
                    continue
                granted = self.effective_attrs(nearer)
                if (
                    nearer.attrs is None
                    or granted.failure
                    or not any(
                        not to_oud.disjoint(leaf, bind.include)
                        and not any(to_oud.covers(out, leaf) for out in bind.exclude)
                        for leaf in self.grants(nearer, decision.resolution.right)
                    )
                ):
                    continue
                rest = m.Ldif.AclAttrSet(
                    names=granted.value.names, negated=not granted.value.negated
                )
                parts = [
                    piece
                    for part in parts
                    for piece in (
                        self.intersect(part, granted.value),
                        self.intersect(part, rest),
                    )
                    if piece.negated or piece.names
                ]
        return [
            decision.model_copy(
                update={"form": decision.form.model_copy(update={"attrs": part})},
            )
            for part in parts
        ]

    def nearer_levels(
        self,
        decision: p.Ldif.AclDecision,
        region: p.Ldif.AclRegion,
    ) -> list[tuple[str, str]]:
        """Return the levels nearer than the denial whose region meets the region."""
        to_oud = FlextLdifServersOidAclToOud
        acp = flext_ldif.c.Ldif.AclConvertType.ORCLACI.value
        entry = flext_ldif.c.Ldif.AclConvertType.ORCLENTRYLEVELACI.value
        rule, right = decision.rule, decision.resolution.right
        bounds = self.scope_depths(region.scope)
        return [
            (key, level)
            for key in self._keys
            if to_oud.is_ancestor_or_self(region.anchor, key)
            and to_oud.is_ancestor_or_self(rule.key, key)
            for level in (entry, acp)
            if not (key == rule.key and level == acp)
            and self.intersects(
                bounds,
                self.level_region(level, right),
                to_oud.depth_below(region.anchor, key),
            )
        ]

    def leaf_grants(
        self,
        decision: p.Ldif.AclDecision,
        nearer: p.Ldif.AclLevelRule,
    ) -> p.Result[list[p.Ldif.AclBindLeaf]]:
        """Return the leaves of one nearer grant that meet the denial.

        Returns:
            The leaves, the empty list when the rule does not conflict, or
            the failure of a partial attribute grant.

        """
        to_oud = FlextLdifServersOidAclToOud
        rule, bind = decision.rule, decision.bind
        result = flext_ldif.r[list[p.Ldif.AclBindLeaf]]
        nearer_attrs = self.effective_attrs(nearer)
        if nearer_attrs.failure:
            return result.from_failure(nearer_attrs)
        leaves = [
            leaf
            for leaf in self.grants(nearer, decision.resolution.right)
            if not to_oud.disjoint(leaf, bind.include)
            and not any(to_oud.covers(excluded, leaf) for excluded in bind.exclude)
        ]
        same_kind = (nearer.attrs is None) == (rule.attrs is None)
        if (
            not leaves
            or not same_kind
            or not self.overlaps(nearer_attrs.value, decision.form.attrs)
        ):
            return result.ok([])
        if not self.contains(nearer_attrs.value, decision.form.attrs):
            return result.fail(
                f"R5: {nearer.dn} grants {decision.resolution.right} on part of "
                f"the attributes {rule.dn} denies; the attribute split has no rule",
            )
        return result.ok(leaves)

    def conflicting(
        self,
        decision: p.Ldif.AclDecision,
        nearer: p.Ldif.AclLevelRule,
    ) -> p.Result[list[p.Ldif.AclBindLeaf]]:
        """Return the grant leaves of one nearer rule the denial would override.

        A filtered grant grants only where its filter matches: its subjects
        leave the whole denial when no farther ACP grants them the right
        (``safe_globally``), and the denial splits by the filter otherwise
        (``filter_split``). A grant on part of the denied attributes is split
        off before (``attribute_parts``).

        Returns:
            The leaves, or the failure for a partial grant.

        """
        result = flext_ldif.r[list[p.Ldif.AclBindLeaf]]
        leaves = self.leaf_grants(decision, nearer)
        if leaves.failure:
            return result.from_failure(leaves)
        if (
            nearer.target_filter is not None
            and nearer.level != flext_ldif.c.Ldif.AclConvertType.ORCLACI.value
            and not all(self.safe_globally(decision, leaf) for leaf in leaves.value)
        ):
            return result.fail(
                f"R5: filtered entry-level grant of {decision.resolution.right} "
                f"at {nearer.dn} inside the denial of {decision.rule.dn}, and a "
                "farther ACP grants the right to its subjects; no measured form "
                "covers it",
            )
        if self.leaves_out(nearer, decision.resolution.right):
            return result.fail(
                f"R5: grant of {decision.resolution.right} to * at {nearer.dn} "
                f"leaves specific subjects to the denial of {decision.rule.dn}; "
                "no rule covers it",
            )
        return result.ok(leaves.value)

    def safe_globally(
        self,
        decision: p.Ldif.AclDecision,
        leaf: p.Ldif.AclBindLeaf,
    ) -> bool:
        """Return whether excluding the leaf from the whole denial region is exact.

        Outside the nearer regions the excluded sessions fall through to
        farther levels; that is exact only when no farther ACP grants the
        right to a subject that may share a session with the leaf. A browse
        denial is never excluded globally: it removes read and compare, which
        attribute grants of any level give back (OID-30 Table 30-2).
        """
        to_oud = FlextLdifServersOidAclToOud
        if (
            decision.resolution.right
            == (_oid.FlextLdifConstantsServersOid).ACL_RIGHT_BROWSE
        ):
            return False
        for farther in self.farther_rules(decision.rule):
            farther_attrs = self.effective_attrs(farther)
            if farther_attrs.failure:
                return False
            if not self.overlaps(farther_attrs.value, decision.form.attrs):
                continue
            for granted in self.grants(farther, decision.resolution.right):
                if any(to_oud.covers(item, granted) for item in decision.bind.exclude):
                    continue
                if not to_oud.disjoint(granted, leaf):
                    return False
        return True

    def place(
        self,
        decision: p.Ldif.AclDecision,
        region: p.Ldif.AclRegion,
        handled: frozenset[tuple[str, str, int]] = frozenset(),
    ) -> p.Result[list[p.Ldif.AciStatement]]:
        """R5 region: place a denial so that nearer grants still decide.

        Returns:
            The placed statements, or the region failure naming the levels.

        """
        return flext_ldif.r.traverse(
            self.attribute_parts(decision, region, handled),
            lambda part: self.place_part(part, region, handled),
        ).map(lambda placed: [item for group in placed for item in group])

    def place_part(
        self,
        decision: p.Ldif.AclDecision,
        region: p.Ldif.AclRegion,
        handled: frozenset[tuple[str, str, int]] = frozenset(),
    ) -> p.Result[list[p.Ldif.AciStatement]]:
        """Place a denial whose attributes no nearer grant covers in part.

        Returns:
            The placed statements, or the region failure naming the levels.

        """
        result = flext_ldif.r[list[p.Ldif.AciStatement]]
        filtered = self.filter_split(decision, region, handled)
        if filtered is not None:
            return filtered
        conflicts = self.nearer_grants(decision, region, handled)
        if conflicts.failure:
            return result.from_failure(conflicts)
        if not conflicts.value:
            return result.ok([self.statement(decision, region)])
        return self.place_widened(decision, region, conflicts.value, handled)

    def place_widened(
        self,
        decision: p.Ldif.AclDecision,
        region: p.Ldif.AclRegion,
        conflicts: list[p.Ldif.AclNearerGrant],
        handled: frozenset[tuple[str, str, int]],
    ) -> p.Result[list[p.Ldif.AciStatement]]:
        """Exclude the globally safe leaves, then split the rest of the region.

        Returns:
            The placed statements, or the region failure naming the levels.

        """
        result = flext_ldif.r[list[p.Ldif.AciStatement]]
        widened = self.widen(
            decision,
            [
                grant.leaf
                for grant in conflicts
                if self.safe_globally(decision, grant.leaf)
            ],
        )
        if widened is None:
            return result.ok([])
        remaining = self.nearer_grants(widened, region, handled)
        if remaining.failure:
            return result.from_failure(remaining)
        if not remaining.value:
            return result.ok([self.statement(widened, region)])
        constants = _oid.FlextLdifConstantsServersOid
        deep_add = (
            widened.resolution.right == constants.ACL_RIGHT_ADD
            and not region.target
            and region.scope == constants.AclScope.DEPTH_TWO
        )
        return (
            self.split_by_child(
                widened,
                region,
                sorted({grant.key for grant in remaining.value}),
                handled,
            )
            if deep_add
            else self.split_region(widened, region, remaining.value, handled)
        )

    def filter_split(
        self,
        decision: p.Ldif.AclDecision,
        region: p.Ldif.AclRegion,
        handled: frozenset[tuple[str, str, int]],
    ) -> p.Result[list[p.Ldif.AciStatement]] | None:
        """R5 complement split by a nearer filtered grant at the region anchor.

        A filtered grant grants the right only where its filter matches. Its
        subjects leave the whole denial when no farther ACP grants them the
        right (``safe_globally``); otherwise the denial splits by the filter:
        outside it everyone is denied, inside it everyone but the granted
        subjects. The measured OUD form is the ``targetfilter`` pair (see
        ``docs/specs/oid-oud-acl-conversion.md``, R5).

        Returns:
            The split statements, ``None`` when no rule needs the split, or
            the failure of a partial grant.

        """
        matched = self.filter_rules(decision, region, handled)
        if matched.failure:
            return flext_ldif.r[list[p.Ldif.AciStatement]].from_failure(matched)
        identity, groups = matched.value
        if not groups:
            return None
        return self.filter_branches(
            decision, region, handled | frozenset(identity), groups
        )

    def filter_rules(
        self,
        decision: p.Ldif.AclDecision,
        region: p.Ldif.AclRegion,
        handled: frozenset[tuple[str, str, int]],
    ) -> p.Result[
        tuple[set[tuple[str, str, int]], dict[str, list[p.Ldif.AclBindLeaf]]]
    ]:
        """Return the unsafe filtered rules at the anchor, grouped by filter.

        Returns:
            The rule identities and their leaves by filter, or the failure of
            a partial or ``*`` grant.

        """
        result = flext_ldif.r[
            tuple[set[tuple[str, str, int]], dict[str, list[p.Ldif.AclBindLeaf]]]
        ]
        constants = _oid.FlextLdifConstantsServersOid
        acp = flext_ldif.c.Ldif.AclConvertType.ORCLACI.value
        right = decision.resolution.right
        identities: set[tuple[str, str, int]] = set()
        groups: dict[str, list[p.Ldif.AclBindLeaf]] = {}
        for key, level in self.nearer_levels(decision, region):
            if key != region.anchor:
                continue
            for nearer in self.rules_at(key, level):
                identity = (nearer.key, nearer.level, nearer.index)
                if (
                    identity in handled
                    or nearer.level != acp
                    or nearer.target_filter is None
                ):
                    continue
                leaves = self.leaf_grants(decision, nearer)
                if leaves.failure:
                    return result.from_failure(leaves)
                if not leaves.value or all(
                    self.safe_globally(decision, leaf) for leaf in leaves.value
                ):
                    continue
                if self.leaves_out(nearer, right):
                    return result.fail(
                        f"R5: grant of {right} to * at {nearer.dn} leaves "
                        f"specific subjects to the denial of {decision.rule.dn}; "
                        "no rule covers it",
                    )
                if right == constants.ACL_RIGHT_ADD:
                    return result.fail(
                        f"R5: filtered grant of add at {nearer.dn} inside the "
                        f"denial of {decision.rule.dn}, and a farther ACP grants "
                        "the right to its subjects; no measured form covers it",
                    )
                groups.setdefault(nearer.target_filter, []).extend(leaves.value)
                identities.add(identity)
        if len(groups) > constants.ACL_OVERRIDE_FILTER_CLASSES_MAX:
            return result.fail(
                f"R5: {len(groups)} different filters lift the denial of "
                f"{decision.rule.dn}; no measured form covers more than "
                f"{constants.ACL_OVERRIDE_FILTER_CLASSES_MAX}",
            )
        return result.ok((identities, groups))

    def filter_branches(
        self,
        decision: p.Ldif.AclDecision,
        region: p.Ldif.AclRegion,
        handled: frozenset[tuple[str, str, int]],
        groups: dict[str, list[p.Ldif.AclBindLeaf]],
    ) -> p.Result[list[p.Ldif.AciStatement]]:
        """Place one denial per truth assignment of the anchor's filters.

        Returns:
            The split statements, or the failure of a branch.

        """
        result = flext_ldif.r[list[p.Ldif.AciStatement]]
        matchers = sorted(groups.items())
        own = decision.form.targetfilter
        statements: list[p.Ldif.AciStatement] = []
        for mask in range(1 << len(matchers)):
            lifted = self.filter_lift(decision, matchers, mask)
            if lifted is None:
                continue
            terms = [
                matcher if mask >> index & 1 else f"(!{matcher})"
                for index, (matcher, _) in enumerate(matchers)
            ]
            every = [*([] if own is None else [own]), *terms]
            targetfilter = every[0] if len(every) == 1 else f"(&{''.join(every)})"
            branch = lifted.model_copy(
                update={
                    "form": lifted.form.model_copy(
                        update={"targetfilter": targetfilter},
                    ),
                },
            )
            placed = self.place(branch, region, handled)
            if placed.failure:
                return placed
            statements.extend(placed.value)
        return result.ok(statements)

    def filter_lift(
        self,
        decision: p.Ldif.AclDecision,
        matchers: list[tuple[str, list[p.Ldif.AclBindLeaf]]],
        mask: int,
    ) -> p.Ldif.AclDecision | None:
        """Exclude the leaves of every filter the branch matches.

        Returns:
            The lifted decision, or ``None`` when nothing is left.

        """
        lifted = decision
        for index, (_, leaves) in enumerate(matchers):
            if not mask >> index & 1:
                continue
            excluded = self.widen(lifted, leaves)
            if excluded is None:
                return None
            lifted = excluded
        return lifted

    @staticmethod
    def maximal_boundaries(
        subtrees: Sequence[str],
        conflicts: list[p.Ldif.AclNearerGrant],
    ) -> list[str]:
        """Return the outermost nodes that must anchor the region split.

        A deeper unfiltered ACP wins over the ones above it, so only the
        deepest subtree matters; a filtered ACP anywhere on the path splits
        first at its own node, so it also bounds the region even above a
        deeper unfiltered ACP.

        Returns:
            The boundary keys that are not below another boundary.

        """
        to_oud = FlextLdifServersOidAclToOud
        deepest = [
            key
            for key in subtrees
            if not any(
                other != key and to_oud.is_ancestor_or_self(other, key)
                for other in subtrees
            )
        ]
        filtered = sorted({
            grant.key for grant in conflicts if grant.target_filter is not None
        })
        boundaries = sorted({*deepest, *filtered})
        return [
            key
            for key in boundaries
            if not any(
                other != key and to_oud.is_ancestor_or_self(other, key)
                for other in boundaries
            )
        ]

    def split_region(
        self,
        decision: p.Ldif.AclDecision,
        region: p.Ldif.AclRegion,
        conflicts: list[p.Ldif.AclNearerGrant],
        handled: frozenset[tuple[str, str, int]] = frozenset(),
    ) -> p.Result[list[p.Ldif.AciStatement]]:
        """R5 region split with the measured OUD forms.

        Returns:
            The split statements, or the failure naming the levels.

        """
        to_oud = FlextLdifServersOidAclToOud
        constants = _oid.FlextLdifConstantsServersOid
        acp = flext_ldif.c.Ldif.AclConvertType.ORCLACI.value
        keys = sorted({grant.key for grant in conflicts})
        if region.anchor in keys:
            at_anchor = [grant for grant in conflicts if grant.key == region.anchor]
            return self.split_at_anchor(decision, region, at_anchor, handled)
        subtrees = [
            key
            for key in keys
            if any(grant.key == key and grant.level == acp for grant in conflicts)
        ]
        maximal = self.maximal_boundaries(subtrees, conflicts)
        points = [
            key
            for key in keys
            if key not in subtrees
            and not any(to_oud.is_ancestor_or_self(node, key) for node in maximal)
        ]
        is_add = decision.resolution.right == constants.ACL_RIGHT_ADD
        targeted = bool(region.target) or region.scope == constants.AclScope.DEPTH_TWO
        if len(maximal) > 1 and not targeted and not is_add:
            return self.split_by_child(decision, region, keys, handled)
        if len(maximal) > 1 or (maximal and targeted) or (points and is_add):
            return flext_ldif.r[list[p.Ldif.AciStatement]].fail(
                f"R5: denial of {decision.resolution.right} at {decision.rule.dn} "
                f"(clause {decision.resolution.clause}) overlaps grants of nearer "
                f"levels at {[self.dn_of(key) for key in keys]}; the region "
                "exclusion has no single measured OUD form (E11)",
            )
        outside = self.without_entries(decision, points)
        statements: list[p.Ldif.AciStatement] = []
        for key in points:
            near = self.widen(
                decision,
                [grant.leaf for grant in conflicts if grant.key == key],
            )
            if near is not None:
                statements.append(
                    self.statement(
                        near,
                        m.Ldif.AclRegion(anchor=key, scope=constants.AclScope.BASE),
                    ),
                )
        if not maximal:
            return flext_ldif.r[list[p.Ldif.AciStatement]].ok([
                self.statement(outside, region),
                *statements,
            ])
        at_node = [grant for grant in conflicts if grant.key == maximal[0]]
        below = self.split_below(outside, region, at_node, handled)
        if below.failure:
            return below
        return flext_ldif.r[list[p.Ldif.AciStatement]].ok([*below.value, *statements])

    def split_by_child(
        self,
        decision: p.Ldif.AclDecision,
        region: p.Ldif.AclRegion,
        keys: Sequence[str],
        handled: frozenset[tuple[str, str, int]] = frozenset(),
    ) -> p.Result[list[p.Ldif.AciStatement]]:
        """E11 (operator decision "Split by child"): one denial per current child.

        Two or more sibling ACP subtrees have no single OUD exclusion form,
        and neither has a nearer level inside an add denial already narrowed
        to two or more levels below the anchor: an add that deep lands under
        a current child, so that denial becomes one ``subordinate`` add denial
        per child. Otherwise
        the denial lands on the anchor itself (``base``) and on each current
        child of the anchor read from the injected directory; a child on a
        path to a nearer level is placed again, so the split descends only
        along those paths. Identical to OID for the directory as converted;
        an entry created later directly under the anchor gets no denial. The
        split statements carry rule E11 in their name, so the anchors whose
        new children go uncovered stay visible.

        Returns:
            The per-child statements, or the failure.

        """
        constants = _oid.FlextLdifConstantsServersOid
        to_oud = FlextLdifServersOidAclToOud
        result = flext_ldif.r[list[p.Ldif.AciStatement]]
        anchor = region.anchor
        split = decision.model_copy(
            update={
                "form": decision.form.model_copy(
                    update={"rule": constants.AclRule.E11},
                ),
            },
        )
        children = sorted(
            key
            for key in self._directory.entries
            if key != anchor
            and to_oud.is_ancestor_or_self(anchor, key)
            and to_oud.depth_below(anchor, key) == 1
        )
        statements: list[p.Ldif.AciStatement] = []
        if region.scope is None:
            statements.append(
                self.statement(
                    split,
                    region.model_copy(update={"scope": constants.AclScope.BASE}),
                ),
            )
        child_scope = (
            constants.AclScope.SUBORDINATE
            if region.scope == constants.AclScope.DEPTH_TWO
            else None
        )
        placed: list[str] = []
        for child in children:
            on_path = any(to_oud.is_ancestor_or_self(child, key) for key in keys)
            child_region = m.Ldif.AclRegion(anchor=child, scope=child_scope)
            if not on_path:
                statements.append(self.statement(split, child_region))
                placed.append(child)
                continue
            grants = self.acp_grants_at(decision, child)
            if grants.failure:
                return result.from_failure(grants)
            pushed = self.widen(
                decision,
                [leaf for leaf, filtered in grants.value if not filtered],
            )
            if pushed is None:
                continue
            inner = self.place(pushed, child_region, handled)
            if inner.failure:
                return inner
            statements.extend(inner.value)
        self.events.append(
            m.Ldif.AclConversionEvent(
                rule=constants.AclRule.E11,
                dn=decision.rule.dn,
                detail=(
                    f"denial of {decision.resolution.right} split over "
                    f"{len(placed)} current child(ren) beside "
                    f"{[self.dn_of(key) for key in keys]}; a child created later "
                    "gets no denial"
                ),
                origin_level=decision.rule.level,
                origin_index=decision.rule.index,
            ),
        )
        return result.ok(statements)

    def acp_grants_at(
        self,
        decision: p.Ldif.AclDecision,
        key: str,
    ) -> p.Result[list[tuple[p.Ldif.AclBindLeaf, bool]]]:
        """Return the ACP leaves at ``key`` and whether the rule is filtered.

        A filtered leaf is encoded by ``filter_split`` at the node, so the
        caller excludes only the unfiltered ones before placing it again.
        """
        leaves: list[tuple[p.Ldif.AclBindLeaf, bool]] = []
        for nearer in self.rules_at(
            key, flext_ldif.c.Ldif.AclConvertType.ORCLACI.value
        ):
            granted = self.conflicting(decision, nearer)
            if granted.failure:
                return flext_ldif.r[list[tuple[p.Ldif.AclBindLeaf, bool]]].from_failure(
                    granted
                )
            leaves.extend(
                (leaf, nearer.target_filter is not None) for leaf in granted.value
            )
        return flext_ldif.r[list[tuple[p.Ldif.AclBindLeaf, bool]]].ok(leaves)

    def without_entries(
        self,
        decision: p.Ldif.AclDecision,
        keys: Sequence[str],
    ) -> p.Ldif.AclDecision:
        """Leave single entries out of a denial with an ``entryDN`` filter.

        Measured on OUD 14.1.2.1 (phase D): ``(!(entryDN=<dn>))`` in
        targetfilter excludes exactly that entry.

        Returns:
            The resulting ``m.Ldif.AclDecision``.

        """
        if not keys:
            return decision
        attr = _oid.FlextLdifConstantsServersOid.OUD_ENTRYDN_ATTR
        terms = "".join(f"({attr}={self.dn_of(key)})" for key in keys)
        excluded = f"(!{terms})" if len(keys) == 1 else f"(!(|{terms}))"
        current = decision.form.targetfilter
        combined = excluded if current is None else f"(&{current}{excluded})"
        return decision.model_copy(
            update={
                "form": decision.form.model_copy(update={"targetfilter": combined}),
            },
        )

    def split_at_anchor(
        self,
        decision: p.Ldif.AclDecision,
        region: p.Ldif.AclRegion,
        at_node: list[p.Ldif.AclNearerGrant],
        handled: frozenset[tuple[str, str, int]] = frozenset(),
    ) -> p.Result[list[p.Ldif.AciStatement]]:
        """The anchor's own entry-level ACI decides first (base or onelevel).

        Returns:
            The inner placement plus the narrowed near statement.

        """
        constants = _oid.FlextLdifConstantsServersOid
        result = flext_ldif.r[list[p.Ldif.AciStatement]]
        is_add = decision.resolution.right == constants.ACL_RIGHT_ADD
        expected = constants.AclScope.SUBORDINATE if is_add else None
        if region.scope != expected:
            return result.fail(
                f"R5: denial of {decision.resolution.right} at {decision.rule.dn} "
                f"meets the entry-level ACI of {self.dn_of(region.anchor)} in "
                f"scope {region.scope}; no rule covers it",
            )
        inner_scope, near_scope = (
            (constants.AclScope.DEPTH_TWO, constants.AclScope.ONELEVEL)
            if is_add
            else (constants.AclScope.SUBORDINATE, constants.AclScope.BASE)
        )
        inner = self.place(
            decision, region.model_copy(update={"scope": inner_scope}), handled
        )
        if inner.failure:
            return inner
        entry = flext_ldif.c.Ldif.AclConvertType.ORCLENTRYLEVELACI.value
        near = self.widen(
            decision,
            [grant.leaf for grant in at_node if grant.level == entry],
        )
        if near is None:
            return inner
        return result.ok([
            *inner.value,
            self.statement(near, region.model_copy(update={"scope": near_scope})),
        ])

    def split_below(
        self,
        decision: p.Ldif.AclDecision,
        region: p.Ldif.AclRegion,
        at_node: list[p.Ldif.AclNearerGrant],
        handled: frozenset[tuple[str, str, int]] = frozenset(),
    ) -> p.Result[list[p.Ldif.AciStatement]]:
        """A nearer ACP below the anchor: exclude its region, then push down.

        The anchor statement excludes the node with ``target!=`` (its
        subtree, or its descendants for add); the denial is placed again at
        the node without the subjects the node's unfiltered ACP grants. A
        filtered grant is split by its filter at the node (``filter_split``).

        Returns:
            The anchor statement plus the pushed placement.

        """
        constants = _oid.FlextLdifConstantsServersOid
        acp = flext_ldif.c.Ldif.AclConvertType.ORCLACI.value
        node = at_node[0].key
        is_add = decision.resolution.right == constants.ACL_RIGHT_ADD
        prefix = constants.OUD_TARGET_SUBTREE_EXCLUSION_PREFIX if is_add else ""
        anchor_statement = self.statement(
            decision,
            region.model_copy(
                update={
                    "target": f"{prefix}{self.dn_of(node)}",
                    "target_negated": True,
                },
            ),
        )
        pushed = self.widen(
            decision,
            [
                grant.leaf
                for grant in at_node
                if grant.level == acp and grant.target_filter is None
            ],
        )
        if pushed is None:
            return flext_ldif.r[list[p.Ldif.AciStatement]].ok([anchor_statement])
        inner = self.place(
            pushed,
            m.Ldif.AclRegion(
                anchor=node,
                scope=constants.AclScope.SUBORDINATE if is_add else None,
            ),
            handled,
        )
        if inner.failure:
            return inner
        return flext_ldif.r[list[p.Ldif.AciStatement]].ok([
            anchor_statement,
            *inner.value,
        ])


__all__: list[str] = ["FlextLdifServersOidAclRegion"]
