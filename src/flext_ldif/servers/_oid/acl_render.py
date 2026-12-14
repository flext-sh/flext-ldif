"""OUD ACI emission and rendering of the conversion rules R1-R9.

Consumes the indexed OID policy (:class:`FlextLdifServersOidAclRegion`) and
emits OUD ACI statements per ``docs/specs/oid-oud-acl-conversion.md`` §4:

- R1/R2/R3: attribute grants keep the origin scope (``orclaci`` subtree,
  ``orclentrylevelaci`` base) and the filter as ``targetfilter``; read and
  compare are granted only where OID decides browse for the subject.
- R4: entry rights are separate ACIs: add ``subordinate``/``onelevel``
  (``dnattr`` reads the parent of the new entry, ``parent[1]``), delete
  with the origin scope, browse as ``objectClass`` read and search
  (operator decision "Emulate minimum"), the added-object constraint as the
  add ``targetfilter``. An entry ACI's ``filter=`` on add is decided on the
  parent (E7): the add goes ``onelevel`` on each existing parent the filter
  matches. A proxy grant is kept pending runtime measurement (R4c).
- R5: every denial below the root DSE becomes a ``deny`` that excludes the
  subjects its ACI grants (R6a) and the privilege groups a farther ACP
  grants by group subject, placed by region (``acl_region.py``).
- R7: every denial at or below an ``AppendToAll`` ACP excludes the
  subjects it grants (operator decision 2026-11-27).
- R6b: a named attribute leaves the ACP's ``*`` ACI; a filtered ACI decides
  before the unfiltered one where its filter matches.
- R8: a grant to OID ``*`` goes to ``ldap:///all`` and a denial to
  ``ldap:///anyone`` (operator decision "Grant all, deny anyone").
- R9: root DSE ``orclaci`` grants land on the suffix root; its denials emit
  nothing.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import flext_ldif
from flext_ldif import m, p, t
from flext_ldif.servers import _oid
from flext_ldif.servers._oid import FlextLdifServersOidAclRegion


class FlextLdifServersOidAclRender(FlextLdifServersOidAclRegion):
    """Emit and render the OUD ACI statements of an indexed OID policy."""

    def _event(self, rule: str, origin: p.Ldif.AclLevelRule, detail: str) -> None:
        """Record one operator-review event at the origin of a level rule."""
        self.events.append(
            m.Ldif.AclConversionEvent(
                rule=rule,
                dn=origin.dn,
                detail=detail,
                origin_level=origin.level,
                origin_index=origin.index,
            ),
        )

    def is_privilege(self, leaf: p.Ldif.AclBindLeaf) -> bool:
        """Return whether a group leaf is a source privilege group (Q5)."""
        constants = _oid.FlextLdifConstantsServersOid
        if leaf.kind != constants.AclLeafKind.GROUP:
            return False
        group = self._directory.groups.get(leaf.key)
        return group is not None and bool(
            group.classes & constants.OID_PRIVILEGE_GROUP_CLASSES,
        )

    def privilege_override(
        self,
        decision: p.Ldif.AclDecision,
    ) -> p.Result[tuple[list[p.Ldif.AclBindLeaf], dict[str, list[p.Ldif.AclBindLeaf]]]]:
        """R5: the privilege groups a farther ACP grants the right by group subject.

        A denial at a lower ACP stays unresolved for a privilege group member
        when a higher ACP grants the right by a group subject (OID-30
        §30.1.6.5, §30.1.3.4.2). No override happens when the denying level's
        ACP carries ``DenyGroupOverride`` (Q4). A filtered higher grant
        overrides only where its filter matches (measured on OID 12.2.1.4).
        A higher grant covering only part of the denied attributes has no
        exact form.

        Returns:
            Group leaves to exclude from the whole denial and, by filter, the
            leaves to exclude where the filter matches; or the failure.

        """
        rule = decision.rule
        result = flext_ldif.r[
            tuple[list[p.Ldif.AclBindLeaf], dict[str, list[p.Ldif.AclBindLeaf]]]
        ]
        own_acp = self.rules_at(
            rule.key, flext_ldif.c.Ldif.AclConvertType.ORCLACI.value
        )
        if any(item.rule.deny_group_override for item in (*own_acp, rule)):
            return result.ok(([], {}))
        excluded: list[p.Ldif.AclBindLeaf] = []
        filtered: dict[str, list[p.Ldif.AclBindLeaf]] = {}
        for higher in self.farther_rules(rule):
            leaves = [
                leaf
                for leaf in self.grants(higher, decision.resolution.right)
                if self.is_privilege(leaf)
            ]
            higher_attrs = self.effective_attrs(higher)
            if not leaves or higher_attrs.failure:
                continue
            attrs = decision.form.attrs
            if rule.attrs is not None and not self.contains(higher_attrs.value, attrs):
                if self.overlaps(higher_attrs.value, attrs):
                    return result.fail(
                        f"R5: privilege group(s) granted {decision.resolution.right} "
                        f"at {higher.dn or '<root DSE>'} cover only part of the "
                        f"attributes denied at {rule.dn}",
                    )
                continue
            if higher.target_filter is None:
                excluded.extend(leaves)
            else:
                filtered.setdefault(higher.target_filter, []).extend(leaves)
        return result.ok((excluded, filtered))

    def _append_grants(
        self,
        decision: p.Ldif.AclDecision,
    ) -> p.Result[list[p.Ldif.AclBindLeaf]]:
        """R7: the subjects an ``AppendToAll`` ACP above the denial grants the right.

        OID appends the clause to every ACP below its point and no lower ACP
        overrides it (OID-30 §30.1.4.1), so every denial at or below excludes
        its subjects; they take no part in the R5 distance precedence
        (operator decision 2026-11-27 "Allow + exclude from denials"). A
        filtered clause, or one on part of the denied attributes, has no
        exact form.

        Returns:
            The leaves to exclude from the whole denial, or the failure.

        """
        to_oud = _oid.FlextLdifServersOidAclToOud
        rule, right = decision.rule, decision.resolution.right
        result = flext_ldif.r[list[p.Ldif.AclBindLeaf]]
        acp = flext_ldif.c.Ldif.AclConvertType.ORCLACI.value
        leaves: list[p.Ldif.AclBindLeaf] = []
        for key in self._keys:
            if not to_oud.is_ancestor_or_self(key, rule.key):
                continue
            for higher in self.rules_at(key, acp):
                granted = self.grants(higher, right)
                if (
                    not higher.rule.append_to_all
                    or not granted
                    or (higher.attrs is None) != (rule.attrs is None)
                ):
                    continue
                attrs = decision.form.attrs
                if higher.attrs is not None and not self.contains(higher.attrs, attrs):
                    if not self.overlaps(higher.attrs, attrs):
                        continue
                    return result.fail(
                        f"R7: AppendToAll grant of {right} at "
                        f"{higher.dn or '<root DSE>'} covers only part of the "
                        f"attributes denied at {rule.dn}; no rule covers it",
                    )
                if higher.target_filter is not None:
                    return result.fail(
                        f"R7: filtered AppendToAll grant of {right} at "
                        f"{higher.dn or '<root DSE>'} above the denial of "
                        f"{rule.dn}; no rule covers it",
                    )
                leaves.extend(granted)
        return result.ok(leaves)

    def _override_on_add(
        self,
        decision: p.Ldif.AclDecision,
        filters: list[str],
    ) -> p.Result[list[p.Ldif.AclDecision]]:
        """R5: a filtered privilege-group grant of add is decided on the parent.

        Returns:
            The denial kept whole when no existing parent of its region
            matches a filter, or the failure when one does.

        """
        constants = _oid.FlextLdifConstantsServersOid
        to_oud = _oid.FlextLdifServersOidAclToOud
        result = flext_ldif.r[list[p.Ldif.AclDecision]]
        rule = decision.rule
        where = f"{rule.level} {rule.index}.{decision.resolution.clause}"
        anchor = rule.key if decision.form.anchor is None else decision.form.anchor
        parents = (
            [anchor]
            if decision.form.targetscope == constants.AclScope.ONELEVEL
            else sorted(
                key
                for key in self._directory.attributes
                if to_oud.is_ancestor_or_self(anchor, key)
            )
        )
        for item in filters:
            for key in parents:
                matched = to_oud.filter_matches(
                    item, self._directory.attributes.get(key, {})
                )
                if matched.failure:
                    return result.fail(f"{rule.dn}: R5: {matched.error}")
                if matched.value:
                    return result.fail(
                        f"R5: privilege group(s) granted add under filter "
                        f"{item} override the denial at {rule.dn} on the "
                        f"parent {self.dn_of(key)}; no OUD form is measured",
                    )
        self._event(
            constants.AclRule.R5,
            rule,
            f"{where}: denial of add kept whole; privilege group(s) granted "
            f"add under filter(s) {filters} match no existing parent; a "
            "matching parent created after the migration is not overridden",
        )
        return result.ok([decision])

    def _override_split(
        self,
        decision: p.Ldif.AclDecision,
        filtered: dict[str, list[p.Ldif.AclBindLeaf]],
    ) -> p.Result[list[p.Ldif.AclDecision]]:
        """R5: a filtered privilege-group grant lifts the denial where it matches.

        Measured on OID 12.2.1.4: a farther filtered grant to a privilege
        group overrides a nearer denial only on the entries its filter
        matches; for add, on the parents it matches. Browse, delete and
        attribute denials split by ``targetfilter``: one denial per
        combination of the filters, each excluding the groups of the filters
        it matches. An add denial stays whole
        when no existing parent of its region matches (a matching parent
        created after the migration is not overridden; the event records it)
        and fails when one does: no OUD form is measured for it.

        Returns:
            The denial split by filter, the denial itself, or the failure.

        """
        constants = _oid.FlextLdifConstantsServersOid
        to_oud = _oid.FlextLdifServersOidAclToOud
        result = flext_ldif.r[list[p.Ldif.AclDecision]]
        bind, rule = decision.bind, decision.rule
        live = {
            item: kept
            for item, leaves in sorted(filtered.items())
            if (
                kept := [
                    leaf
                    for leaf in leaves
                    if not to_oud.disjoint(leaf, bind.include)
                    and not any(to_oud.covers(out, leaf) for out in bind.exclude)
                ]
            )
        }
        if not live:
            return result.ok([decision])
        if decision.resolution.right == constants.ACL_RIGHT_ADD:
            return self._override_on_add(decision, sorted(live))
        classes: dict[
            tuple[tuple[str, str], ...], tuple[list[str], list[p.Ldif.AclBindLeaf]]
        ] = {}
        for item, leaves in live.items():
            identity = tuple(sorted({(leaf.kind, leaf.key) for leaf in leaves}))
            classes.setdefault(identity, ([], leaves))[0].append(item)
        if len(classes) > constants.ACL_OVERRIDE_FILTER_CLASSES_MAX:
            return result.fail(
                f"R5: filters {sorted(live)} grant {decision.resolution.right} to "
                f"{len(classes)} different privilege group sets over the denial at "
                f"{rule.dn}; the partition has no rule",
            )
        own = decision.form.targetfilter
        matchers = [
            (
                items[0] if len(items) == 1 else f"(|{''.join(sorted(items))})",
                leaves,
            )
            for items, leaves in classes.values()
        ]
        splits: list[p.Ldif.AclDecision] = []
        for mask in range(1 << len(matchers)):
            terms = [
                matcher if mask >> index & 1 else f"(!{matcher})"
                for index, (matcher, _) in enumerate(matchers)
            ]
            lifted = self.widen(
                decision,
                [
                    leaf
                    for index, (_, leaves) in enumerate(matchers)
                    if mask >> index & 1
                    for leaf in leaves
                ],
            )
            if lifted is None:
                continue
            every = [*([] if own is None else [own]), *terms]
            targetfilter = every[0] if len(every) == 1 else f"(&{''.join(every)})"
            splits.append(
                lifted.model_copy(
                    update={
                        "form": lifted.form.model_copy(
                            update={"targetfilter": targetfilter},
                        ),
                    },
                ),
            )
        return result.ok(splits)

    def browse_resolved(
        self,
        rule: p.Ldif.AclLevelRule,
        leaf: p.Ldif.AclBindLeaf,
    ) -> tuple[bool, list[t.Ldif.AclBrowsePlacement]]:
        """R1: whether the subject has browse decided, and where a session browses.

        OID returns attribute values only with browse on the entry (OID-30
        Table 30-2, Table 30-3), and it decides browse and the attribute right
        per session, from all of its groups. A level whose entry ACI names
        browse for a subject covering this one decides browse for all of its
        sessions; denials are R5's. A grant of browse holds only for its own
        subject and on the entries its ACI filter matches. Every browse grant
        meeting the grant's region counts: on the rule's own level and the
        farther ACPs (placed at the rule's anchor; the anchor's entry level on
        the anchor alone) and, for an ACP rule, on the nearer levels below it
        (placed at that entry, or its subtree for an ACP). A grant to a subject
        covering this one needs nothing more, to a narrower one that subject,
        and to any other subject a session holding both, unless no session can
        (measured on OUD 14.1.2.1).

        Returns:
            Whether some level decides browse for the subject, and the
            placements: subject, required subject, filter, anchor, scope.

        """
        constants = _oid.FlextLdifConstantsServersOid
        to_oud = _oid.FlextLdifServersOidAclToOud
        acp = flext_ldif.c.Ldif.AclConvertType.ORCLACI.value
        entry = flext_ldif.c.Ldif.AclConvertType.ORCLENTRYLEVELACI.value
        base = constants.AclScope.BASE.value
        own_scope = base if rule.level == entry else None
        chain = [(key, acp) for key in self.farther_acp_keys(rule)]
        sources: list[tuple[tuple[str, str], bool, str, str | None]] = [
            (place, True, rule.key, own_scope)
            for place in ((rule.key, rule.level), *chain)
        ]
        if rule.level == acp:
            sources.append(((rule.key, entry), False, rule.key, base))
            sources.extend(
                ((key, level), False, key, base if level == entry else None)
                for key in self._keys
                if key != rule.key and to_oud.is_ancestor_or_self(rule.key, key)
                for level in (entry, acp)
            )
        decided = False
        placements: list[t.Ldif.AclBrowsePlacement] = []
        for (key, level), deciding, anchor, scope in sources:
            for item in self.rules_at(key, level):
                if item.attrs is not None:
                    continue
                for clause in item.clauses:
                    permissions = {
                        token.casefold() for token in clause.subject.permissions
                    }
                    if clause.leaf is None or not (
                        {"browse", "nobrowse"} & permissions
                    ):
                        continue
                    granted = bool({"read", "search"} & clause.allow)
                    wider = to_oud.covers(clause.leaf, leaf)
                    decided = decided or (wider and deciding)
                    if not granted or to_oud.disjoint(
                        clause.leaf,
                        leaf,
                    ):
                        continue
                    subject, also = (
                        (leaf, None)
                        if wider
                        else (clause.leaf, None)
                        if to_oud.covers(leaf, clause.leaf)
                        else (leaf, clause.leaf)
                    )
                    placements.append((
                        subject,
                        also,
                        item.target_filter,
                        anchor,
                        scope,
                    ))
        return decided, placements

    @staticmethod
    def browse_coupled(
        leaf: p.Ldif.AclBindLeaf,
        targetfilter: str | None,
        home: tuple[str, str | None],
        grants: list[t.Ldif.AclBrowsePlacement],
    ) -> list[t.Ldif.AclBrowsePlacement]:
        """R1: the placements of a read or compare grant under its browse.

        Each placement is a subject (the grant's own, or a narrower one that
        browses), the subject a session must also hold (a browse holder
        unrelated to the grant's subject), the grant's filter narrowed to the
        entries browsed, and where it lands. A placement the grant's own
        unfiltered placement already covers is dropped.

        Returns:
            The placements; the grant unchanged at ``home`` when its subject
            browses all of it or browse is granted nowhere (R5 decides that).

        """

        def narrowed(filters: set[str | None]) -> str | None:
            if None in filters:
                return targetfilter
            named = sorted(item for item in filters if item is not None)
            browse = named[0] if len(named) == 1 else f"(|{''.join(named)})"
            return browse if targetfilter is None else f"(&{targetfilter}{browse})"

        anchor, scope = home
        by_place: dict[
            tuple[str, str, str, str],
            tuple[t.Ldif.AclBrowsePlacement, set[str | None]],
        ] = {}
        for subject, also, item_filter, place, place_scope in grants:
            found = by_place.setdefault(
                (
                    subject.key,
                    "" if also is None else also.key,
                    place,
                    place_scope or "",
                ),
                ((subject, also, None, place, place_scope), set()),
            )
            found[1].add(item_filter)
        own_key = (leaf.key, "", anchor, scope or "")
        own_whole = by_place.get(own_key, ((leaf, None, None, anchor, scope), set()))[1]
        if not grants or None in own_whole:
            return [(leaf, None, targetfilter, anchor, scope)]
        placements: list[t.Ldif.AclBrowsePlacement] = []
        for key, ((subject, also, _, place, place_scope), filters) in sorted(
            by_place.items(),
            key=lambda pair: (
                pair[0][2] != anchor,
                pair[0][2],
                pair[0][3] != scope or "",
                pair[0][0] != leaf.key,
                pair[0][0],
                pair[0][1],
            ),
        ):
            reached = filters if key == own_key else filters - own_whole
            if reached:
                placements.append((
                    subject,
                    also,
                    narrowed(reached),
                    place,
                    place_scope,
                ))
        return placements

    def form(
        self,
        rule: p.Ldif.AclLevelRule,
        resolution: p.Ldif.AclResolution,
    ) -> p.Result[list[p.Ldif.AclForm]]:
        """Return the OUD rights, attributes, filter, scope and rule of a decision.

        Returns:
            The forms (one per matching parent under E7), or the failure.

        """
        constants = _oid.FlextLdifConstantsServersOid
        result = flext_ldif.r[list[p.Ldif.AclForm]]
        entry_level = rule.level == flext_ldif.c.Ldif.AclConvertType.ORCLENTRYLEVELACI
        scope = constants.AclScope.BASE.value if entry_level else None
        deny = resolution.effect == constants.AclEffect.DENY
        if rule.attrs is not None:
            attrs = self.effective_attrs(rule)
            if attrs.failure:
                return result.from_failure(attrs)
            identity = constants.AclRule.R2 if entry_level else constants.AclRule.R1
            return result.ok([
                m.Ldif.AclForm.model_validate({
                    "rights": (resolution.right,),
                    "attrs": attrs.value,
                    "targetfilter": rule.target_filter,
                    "targetscope": scope,
                    "rule": constants.AclRule.R5 if deny else identity,
                }),
            ])
        if resolution.right == constants.ACL_RIGHT_ADD:
            return self.add_form(rule, resolution)
        if resolution.right == constants.ACL_RIGHT_PROXY and not deny:
            self._event(
                constants.AclRule.R4C,
                rule,
                f"{rule.level} {rule.index}.{resolution.clause}: proxy kept with "
                "the source scope, evaluated on the impersonated identity's entry "
                "(conversion rules R4, pending runtime measurement); the "
                "bind user still needs the proxied-auth privilege (E2)",
            )
        return result.ok([self.entry_form(rule, resolution, scope)])

    def add_form(
        self,
        rule: p.Ldif.AclLevelRule,
        resolution: p.Ldif.AclResolution,
    ) -> p.Result[list[p.Ldif.AclForm]]:
        """R4a/R4d: add is decided on the new entry (OUD-9 §9.2.3.3).

        An OID entry ACI's filter is decided on the parent (E7, measured on
        OID 12.2.1.4), so a filtered add becomes the forms of
        :meth:`filtered_add_forms`.

        Returns:
            The add forms, or the failure.

        """
        constants = _oid.FlextLdifConstantsServersOid
        result = flext_ldif.r[list[p.Ldif.AclForm]]
        deny = resolution.effect == constants.AclEffect.DENY
        constraint = (
            None
            if deny or not resolution.added_object_constraint
            else _oid.FlextLdifServersOidAclToOud.validate_ldap_filter(
                resolution.added_object_constraint,
            ).value
        )
        if rule.target_filter is not None:
            return self.filtered_add_forms(rule, resolution, constraint)
        return result.ok([
            m.Ldif.AclForm.model_validate({
                "rights": (constants.ACL_RIGHT_ADD,),
                "attrs": self.every_attribute(),
                "targetfilter": constraint,
                "targetscope": self.add_scope(rule.level),
                "rule": constants.AclRule.R5
                if deny
                else constants.AclRule.R4D
                if constraint
                else constants.AclRule.R4A,
            }),
        ])

    def filtered_add_forms(
        self,
        rule: p.Ldif.AclLevelRule,
        resolution: p.Ldif.AclResolution,
        constraint: str | None,
    ) -> p.Result[list[p.Ldif.AclForm]]:
        """E7: a filtered add is decided on the parent of the new entry.

        OID evaluates an entry ACI's ``filter=`` on the entry the operation
        acts on; for add that is the parent, and in an ACP every parent of
        the subtree counts (measured on OID 12.2.1.4: a matching parent and
        its matching descendants admit the add, a non-matching parent does
        not). OUD's add ``targetfilter`` matches the new entry instead, so the
        add (grant or denial) is placed ``onelevel`` on each existing parent
        the filter matches: the ACP entry and its descendants, or the
        ``orclentrylevelaci`` entry alone. The added-object constraint stays
        the ``targetfilter`` of the new entry. A parent created after the
        migration is not covered; the event records it.

        Returns:
            One form per matching parent, or the filter failure.

        """
        constants = _oid.FlextLdifConstantsServersOid
        to_oud = _oid.FlextLdifServersOidAclToOud
        result = flext_ldif.r[list[p.Ldif.AclForm]]
        deny = resolution.effect == constants.AclEffect.DENY
        filter_text = str(rule.target_filter)
        candidates = (
            [rule.key]
            if rule.level == flext_ldif.c.Ldif.AclConvertType.ORCLENTRYLEVELACI
            else sorted(
                key
                for key in self._directory.attributes
                if to_oud.is_ancestor_or_self(rule.key, key)
            )
        )
        parents: list[str] = []
        for key in candidates:
            if key not in self._directory.attributes:
                return result.fail(
                    f"{rule.dn}: E7: entry {self.dn_of(key)} is not in the "
                    "migrated directory, so the filter cannot be evaluated",
                )
            matched = to_oud.filter_matches(
                filter_text, self._directory.attributes[key]
            )
            if matched.failure:
                return result.fail(f"{rule.dn}: E7: {matched.error}")
            if matched.value:
                parents.append(key)
        self._event(
            constants.AclRule.E7,
            rule,
            f"{rule.level} {rule.index}.{resolution.clause}: "
            f"{'denial' if deny else 'grant'} of add under filter {filter_text} "
            f"placed onelevel on {len(parents)} existing parent(s) the filter "
            "matches; a matching parent created after the migration is not "
            "covered",
        )
        return result.ok([
            m.Ldif.AclForm.model_validate({
                "rights": (constants.ACL_RIGHT_ADD,),
                "attrs": self.every_attribute(),
                "targetfilter": constraint,
                "targetscope": constants.AclScope.ONELEVEL.value,
                "anchor": key,
                "rule": constants.AclRule.R5
                if deny
                else constants.AclRule.R4D
                if constraint
                else constants.AclRule.R4A,
            })
            for key in parents
        ])

    def entry_form(
        self,
        rule: p.Ldif.AclLevelRule,
        resolution: p.Ldif.AclResolution,
        scope: str | None,
    ) -> p.Ldif.AclForm:
        """R4b/R4c/R4e and the R5 browse and proxy denials for one entry right.

        Returns:
            The resulting ``m.Ldif.AclForm``.

        """
        constants = _oid.FlextLdifConstantsServersOid
        right = resolution.right
        deny = resolution.effect == constants.AclEffect.DENY
        rights: tuple[str, ...] = (right,)
        attrs = self.every_attribute()
        identity = (
            constants.AclRule.R4C
            if right == constants.ACL_RIGHT_PROXY
            else constants.AclRule.R4B
        )
        browse_rights = {
            constants.ACL_RIGHT_BROWSE,
            constants.ACL_RIGHT_READ,
            constants.ACL_RIGHT_SEARCH,
        }
        if right in browse_rights:
            rights = (
                constants.ACL_BROWSE_DENIAL_RIGHTS
                if deny
                else constants.ACL_BROWSE_GRANT_RIGHTS
            )
            if not deny:
                attrs = m.Ldif.AclAttrSet(
                    names=frozenset({constants.ACL_BROWSE_GRANT_ATTRIBUTE}),
                )
            identity = constants.AclRule.R4E
        return m.Ldif.AclForm.model_validate({
            "rights": rights,
            "attrs": attrs,
            "targetfilter": rule.target_filter,
            "targetscope": scope,
            "rule": constants.AclRule.R5 if deny else identity,
        })

    @staticmethod
    def granted_leaf(leaf: p.Ldif.AclBindLeaf) -> p.Ldif.AclBindLeaf:
        """R8 (operator decision "Grant all, deny anyone"): ``*`` grants go to all.

        Returns:
            The resulting ``m.Ldif.AclBindLeaf``.

        """
        constants = _oid.FlextLdifConstantsServersOid
        if leaf.kind != constants.AclLeafKind.ANYONE:
            return leaf
        return m.Ldif.AclBindLeaf(
            kind=constants.AclLeafKind.ALL,
            value=constants.OUD_BIND_ALL,
            key=constants.OUD_BIND_ALL,
        )

    def allow_statements(
        self,
        rule: p.Ldif.AclLevelRule,
        resolution: p.Ldif.AclResolution,
    ) -> p.Result[list[p.Ldif.AciStatement]]:
        """R1-R4 and R9 for one grant; a ``*`` grant leaves out (R6a) subjects.

        Returns:
            The grant's statements, or the failure.

        """
        constants = _oid.FlextLdifConstantsServersOid
        forms = self.form(rule, resolution)
        if forms.failure:
            return flext_ldif.r[list[p.Ldif.AciStatement]].from_failure(forms)
        no_grants: list[t.Ldif.AclBrowsePlacement] = []
        browse, grants = (
            (True, no_grants)
            if rule.attrs is None
            else self.browse_resolved(rule, resolution.leaf)
        )
        statements: list[p.Ldif.AciStatement] = []
        for form in forms.value:
            rights = tuple(
                item
                for item in form.rights
                if browse or item not in constants.ACL_BROWSE_DENIAL_RIGHTS
            )
            if rights != form.rights:
                self._event(
                    constants.AclRule.R1,
                    rule,
                    f"{rule.level} {rule.index}.{resolution.clause}: "
                    f"{resolution.right} needs browse, which no level decides "
                    "for the subject; nothing granted",
                )
            if not rights:
                continue
            home = (
                rule.key if form.anchor is None else form.anchor,
                form.targetscope,
            )
            placements: list[t.Ldif.AclBrowsePlacement] = (
                self.browse_coupled(
                    resolution.leaf,
                    form.targetfilter,
                    home,
                    grants,
                )
                if set(rights) & set(constants.ACL_BROWSE_DENIAL_RIGHTS)
                else [(resolution.leaf, None, form.targetfilter, *home)]
            )
            for subject, also, targetfilter, anchor, scope in placements:
                kept = form.model_copy(
                    update={
                        "rights": rights,
                        "targetfilter": targetfilter,
                        "targetscope": scope,
                        "rule": form.rule if rule.key else constants.AclRule.R9,
                    },
                )
                statements.append(
                    self.statement(
                        m.Ldif.AclDecision.model_validate({
                            "rule": rule,
                            "resolution": resolution,
                            "form": kept,
                            "bind": m.Ldif.AclBindRule.model_validate({
                                "include": self.granted_leaf(subject),
                                "exclude": resolution.excluded,
                                "require": () if also is None else (also,),
                            }),
                        }),
                        m.Ldif.AclRegion(anchor=anchor, scope=scope),
                    ),
                )
        return flext_ldif.r[list[p.Ldif.AciStatement]].ok(statements)

    def deny_statements(
        self,
        rule: p.Ldif.AclLevelRule,
        resolution: p.Ldif.AclResolution,
    ) -> p.Result[list[p.Ldif.AciStatement]]:
        """R5 for one denial, with R6b filter precedence and region placement.

        A root DSE denial emits nothing (R9): above it only the OUD default
        denial exists.

        Returns:
            The denial's statements, or the failure.

        """
        constants = _oid.FlextLdifConstantsServersOid
        result = flext_ldif.r[list[p.Ldif.AciStatement]]
        if not rule.key:
            self._event(
                constants.AclRule.R9,
                rule,
                f"root DSE denial {rule.index}.{resolution.clause} of "
                f"{resolution.right} emits nothing",
            )
            return result.ok([])
        forms = self.form(rule, resolution)
        if forms.failure:
            return result.from_failure(forms)
        statements: list[p.Ldif.AciStatement] = []
        for form in forms.value:
            decision = m.Ldif.AclDecision.model_validate({
                "rule": rule,
                "resolution": resolution,
                "form": form,
                "bind": m.Ldif.AclBindRule.model_validate({
                    "include": resolution.leaf,
                    "exclude": resolution.excluded,
                }),
            })
            appended = self._append_grants(decision)
            if appended.failure:
                return result.from_failure(appended)
            widened = self.widen(decision, appended.value)
            if widened is None:
                continue
            splits = self.overridden(widened)
            if splits.failure:
                return result.from_failure(splits)
            for split in splits.value:
                placed = self.place(
                    split,
                    m.Ldif.AclRegion(
                        anchor=rule.key if form.anchor is None else form.anchor,
                        scope=form.targetscope,
                    ),
                )
                if placed.failure:
                    return placed
                statements.extend(placed.value)
        return result.ok(statements)

    def overridden(
        self,
        decision: p.Ldif.AclDecision,
    ) -> p.Result[list[p.Ldif.AclDecision]]:
        """Apply the privilege-group override, then the R6b filter precedence.

        Returns:
            The denial's decisions ready to place, or the failure.

        """
        return flext_ldif.r.traverse(
            self.override_parts(decision), self._overridden_part
        ).map(lambda groups: [item for group in groups for item in group])

    def override_parts(
        self,
        decision: p.Ldif.AclDecision,
    ) -> list[p.Ldif.AclDecision]:
        """Split a denial's attributes where a farther privilege grant covers part.

        Returns:
            The denial itself, or one denial per attribute part, each inside
            or outside every farther privilege-group grant of the right.

        """
        rule = decision.rule
        if rule.attrs is None:
            return [decision]
        parts = [decision.form.attrs]
        for higher in self.farther_rules(rule):
            granted = self.effective_attrs(higher)
            if granted.failure or not any(
                self.is_privilege(leaf)
                for leaf in self.grants(higher, decision.resolution.right)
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

    def _overridden_part(
        self,
        decision: p.Ldif.AclDecision,
    ) -> p.Result[list[p.Ldif.AclDecision]]:
        result = flext_ldif.r[list[p.Ldif.AclDecision]]
        override = self.privilege_override(decision)
        if override.failure:
            return result.from_failure(override)
        whole, filtered = override.value
        widened = self.widen(decision, whole)
        if widened is None:
            return result.ok([])
        return self._override_split(widened, filtered).flat_map(
            lambda lifted: flext_ldif.r.traverse(lifted, self.filter_precedence).map(
                lambda groups: [item for group in groups for item in group],
            ),
        )

    def filter_precedence(
        self,
        decision: p.Ldif.AclDecision,
    ) -> p.Result[list[p.Ldif.AclDecision]]:
        """R6b: a filtered ACI of the level decides before the unfiltered one.

        Where a filter matches, the unfiltered denial excludes the subjects
        the filtered ACI grants; elsewhere it stays whole (OID-30
        §30.1.6.2.1-2). More than one overlapping filter is reported as E6.

        Returns:
            The denial split by filter, the denial itself, or the failure for a
            filtered ``*`` grant that leaves specific subjects out (R6a).

        """
        result = flext_ldif.r[list[p.Ldif.AclDecision]]
        rule = decision.rule
        if rule.target_filter is not None:
            return result.ok([decision])
        grants: dict[str, list[p.Ldif.AclBindLeaf]] = {}
        for other in self.rules_at(rule.key, rule.level):
            other_attrs = self.effective_attrs(other)
            if (
                other.target_filter is None
                or (other.attrs is None) != (rule.attrs is None)
                or other_attrs.failure
                or not self.overlaps(other_attrs.value, decision.form.attrs)
            ):
                continue
            if self.leaves_out(other, decision.resolution.right):
                return result.fail(
                    f"R6b: filtered grant of {decision.resolution.right} to * at "
                    f"{rule.dn} leaves specific subjects out; no rule covers it",
                )
            leaves = self.grants(other, decision.resolution.right)
            if leaves:
                grants.setdefault(other.target_filter, []).extend(leaves)
        if not grants:
            return result.ok([decision])
        if len(grants) > 1:
            self._event(
                _oid.FlextLdifConstantsServersOid.AclRule.E6,
                rule,
                f"overlapping filters {sorted(grants)} decide in OID in a "
                "non-deterministic order",
            )
        negations = [f"(!{item})" for item in sorted(grants)]
        outside_filter = (
            negations[0] if len(negations) == 1 else f"(&{''.join(negations)})"
        )
        outside = decision.model_copy(
            update={
                "form": decision.form.model_copy(
                    update={"targetfilter": outside_filter},
                ),
            },
        )
        inside = [
            narrowed.model_copy(
                update={
                    "form": narrowed.form.model_copy(update={"targetfilter": item}),
                },
            )
            for item, leaves in sorted(grants.items())
            if (narrowed := self.widen(decision, leaves)) is not None
        ]
        return result.ok([outside, *inside])

    @staticmethod
    def _add_leaf(leaf: p.Ldif.AclBindLeaf) -> p.Result[p.Ldif.AclBindLeaf]:
        """R4a: rebind an add subject to the parent of the new entry.

        OID add on X authorizes children of X while OUD evaluates add on the
        new entry (OUD-9 §9.2.3.3). ``dnattr`` reads X's attribute, which is
        ``userattr="parent[1].<a>#USERDN"`` (OUD-9 §9.4.4.7, §9.4.4.9).
        ``self`` (the bind DN equals X) is X's ``entryDN``:
        ``userattr="parent[1].entryDN#USERDN"`` (measured on OID 12.2.1.4 and
        OUD 14.1.2.1: grant, denial and exclusion admit and refuse the same
        adds).

        Returns:
            The parent-bound leaf.

        """
        constants = _oid.FlextLdifConstantsServersOid
        kinds = constants.AclLeafKind
        if leaf.kind == kinds.SELF:
            value = f"{constants.OUD_USERATTR_PARENT}{constants.OUD_ADD_SELF_ATTR}"
            return flext_ldif.r[p.Ldif.AclBindLeaf].ok(
                leaf.model_copy(
                    update={
                        "kind": kinds.USERATTR,
                        "value": value,
                        "key": value.lower(),
                    },
                ),
            )
        if leaf.kind != kinds.USERATTR:
            return flext_ldif.r[p.Ldif.AclBindLeaf].ok(leaf)
        value = f"{constants.OUD_USERATTR_PARENT}{leaf.value}"
        return flext_ldif.r[p.Ldif.AclBindLeaf].ok(
            leaf.model_copy(update={"value": value, "key": value.lower()}),
        )

    @classmethod
    def finalize(cls, statement: p.Ldif.AciStatement) -> p.Result[p.Ldif.AciStatement]:
        """Bind every subject of an add statement to the parent entry (R4a).

        Returns:
            The statement ready to render, or the add-subject failure.

        """
        if _oid.FlextLdifConstantsServersOid.ACL_RIGHT_ADD not in statement.rights:
            return flext_ldif.r[p.Ldif.AciStatement].ok(statement)
        bind = statement.bind
        leaves = flext_ldif.r.traverse((bind.include, *bind.exclude), cls._add_leaf)
        if leaves.failure:
            return flext_ldif.r[p.Ldif.AciStatement].fail(
                f"{statement.origin_dn}: {leaves.error}",
            )
        include, *exclude = leaves.value
        return flext_ldif.r[p.Ldif.AciStatement].ok(
            statement.model_copy(
                update={
                    "bind": m.Ldif.AclBindRule.model_validate({
                        "include": include,
                        "exclude": tuple(exclude),
                    }),
                },
            ),
        )

    def emit(self) -> p.Result[list[p.Ldif.AciStatement]]:
        """Emit every statement of the policy in level order.

        Returns:
            All statements, or the first failure.

        """
        constants = _oid.FlextLdifConstantsServersOid
        entry = flext_ldif.c.Ldif.AclConvertType.ORCLENTRYLEVELACI.value
        acp = flext_ldif.c.Ldif.AclConvertType.ORCLACI.value
        statements: list[p.Ldif.AciStatement] = []
        for rule in self.rules_at("", entry):
            self._event(
                constants.AclRule.R9,
                rule,
                f"root DSE orclentrylevelaci {rule.index} governs the root DSE "
                "only; OUD global ACIs own it (not relocated)",
            )
        for key in self._keys:
            for level in (entry, acp):
                if not key and level == entry:
                    continue
                for rule in self.rules_at(key, level):
                    for resolution in self.resolutions(rule):
                        produced = (
                            self.deny_statements(rule, resolution)
                            if resolution.effect == constants.AclEffect.DENY
                            else self.allow_statements(rule, resolution)
                        )
                        if produced.failure:
                            return produced
                        finalized = flext_ldif.r.traverse(produced.value, self.finalize)
                        if finalized.failure:
                            return flext_ldif.r[list[p.Ldif.AciStatement]].from_failure(
                                finalized
                            )
                        statements.extend(finalized.value)
        return flext_ldif.r[list[p.Ldif.AciStatement]].ok(statements)

    @staticmethod
    def render_leaf(leaf: p.Ldif.AclBindLeaf) -> str:
        """Render one bind-rule subject (R8 table).

        Returns:
            The resulting ``str``.

        """
        constants = _oid.FlextLdifConstantsServersOid
        kinds = constants.AclLeafKind
        prefix = flext_ldif.c.Ldif.LDAP_PREFIX
        userdn = flext_ldif.c.Ldif.OudSubjectType.USERDN.value
        match leaf.kind:
            case kinds.GROUP:
                return f'{(flext_ldif.c.Ldif.OudSubjectType.GROUPDN).value}="{prefix}{
                    leaf.value
                }"'
            case kinds.USERATTR:
                keyword = flext_ldif.c.Ldif.OudSubjectType.USERATTR.value
                return f'{keyword}="{leaf.value}{
                    (flext_ldif.c.Ldif.UserAttrSuffix.USERDN).value
                }"'
            case kinds.GROUPATTR:
                keyword = flext_ldif.c.Ldif.OudSubjectType.USERATTR.value
                return f'{keyword}="{leaf.value}{
                    (flext_ldif.c.Ldif.UserAttrSuffix.GROUPDN).value
                }"'
            case kinds.USER_SUBTREE:
                url = f"{prefix}{leaf.value}{constants.OUD_USERDN_SUBTREE_URL_SUFFIX}"
                return f'({userdn}="{url}" and {userdn}!="{prefix}{leaf.value}")'
            case kinds.USER_TREE:
                url = f"{prefix}{leaf.value}{constants.OUD_USERDN_SUBTREE_URL_SUFFIX}"
                return f'{userdn}="{url}"'
            case _:
                return f'{userdn}="{prefix}{leaf.value}"'

    @classmethod
    def render_bind(cls, bind: p.Ldif.AclBindRule) -> str:
        """Render a subject with its R1 requirements and R5 exclusions.

        ``(S and R1 and not (E1 or E2))``: the session matches the subject,
        every required subject, and none of the exclusions.

        Returns:
            The OUD bind rule.

        """
        matched = " and ".join(
            cls.render_leaf(leaf) for leaf in (bind.include, *bind.require)
        )
        if not bind.exclude:
            return f"({matched})" if bind.require else matched
        excluded = " or ".join(cls.render_leaf(leaf) for leaf in bind.exclude)
        if len(bind.exclude) > 1:
            excluded = f"({excluded})"
        return f"({matched} and not {excluded})"

    @staticmethod
    def target_parts(statement: p.Ldif.AciStatement) -> list[str]:
        """Render the target keywords in OUD order (target, attr, filter, scope).

        Returns:
            The resulting ``list[str]``.

        """
        parts: list[str] = []
        if statement.target:
            operator = (
                flext_ldif.c.Ldif.OUD_ATTR_NEGATION if statement.target_negated else "="
            )
            parts.append(
                f'(target{operator}"{flext_ldif.c.Ldif.LDAP_PREFIX}{statement.target}")',
            )
        names = flext_ldif.c.Ldif.OUD_ATTR_OR.join(sorted(statement.attrs.names))
        if statement.attrs.negated and names:
            parts.append(f'(targetattr{flext_ldif.c.Ldif.OUD_ATTR_NEGATION}"{names}")')
        else:
            everything = _oid.FlextLdifConstantsServersOid.OUD_TARGETATTR_ALL
            parts.append(f'(targetattr="{names or everything}")')
        if statement.targetfilter:
            parts.append(f'(targetfilter="{statement.targetfilter}")')
        if statement.targetscope is not None:
            parts.append(f'(targetscope="{statement.targetscope}")')
        return parts

    @classmethod
    def render_statement(cls, statement: p.Ldif.AciStatement) -> str:
        """Render one statement as a single-line OUD ``aci`` value (no prefix).

        Returns:
            The resulting ``str``.

        """
        rights = ",".join(statement.rights)
        clause = f"{statement.effect} ({rights}) {cls.render_bind(statement.bind)};)"
        head = f'({flext_ldif.c.Ldif.ACI_VERSION}; acl "{statement.name}";'
        return f"{''.join(cls.target_parts(statement))}{head} {clause}"


__all__: list[str] = ["FlextLdifServersOidAclRender"]
