"""Configuration patches that make dead rules able to fire again, each checked by the analyzer.

A rule is dead because its events miss every include rule of the event type (or the type is
not logged at all), or because an exclusion rule matches all of them. Two edits fix this
without dropping anything the configuration logs today:

* **include**: add include rules that cover every event of the rule. They come from a
  formula the rule *implies*: a disjunction of conjunctions of Sysmon conditions
  (``implied``). Because the rule implies it, every event that could fire the rule is
  logged once the formula is an include filter.
* **narrow**: an exclusion ``E`` that kills the rule becomes ``E AND NOT N``, where ``N`` is
  a condition on one field that the rule implies (``guard``). Events of the rule satisfy
  ``N``, so the narrowed exclusion no longer drops them; everything else that ``E`` dropped
  is still dropped. When no such ``N`` exists the exclusion is removed.

Both edits only enlarge the set of logged events, so no rule alive before a patch can be
dead after it. The analyzer re-checks the patched configuration; rounds repeat while some
rule is still dead and a new edit is possible.
"""

from __future__ import annotations

import copy
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from .sigma import MULTI, SINGLE
from .sysmon import ID_TAG, SCHEMA, Condition, element_nodes, parse_root

KIND_OP = {"eq": "is", "prefix": "begin with", "suffix": "end with", "contains": "contains"}
NEGATE = {"is": "is not", "contains": "excludes", "begin with": "not begin with", "end with": "not end with"}
SPECIFICITY = {"is": 3, "end with": 2, "begin with": 2, "contains": 1}
MAX_ALTS = 64            # largest disjunction kept when distributing a conjunction
MAX_OR = 256             # largest disjunction an include patch may add for one rule and event type


def _cond(f: str, op: str, lit: str) -> Condition:
    return Condition(f, op, (lit.lower(),), lit)


def _uniq(items):
    seen, out = set(), []
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def implied(node, eid: int, fields: frozenset[str]):
    """A formula over Sysmon conditions that the rule implies for one event ID.

    Returns a list of alternatives, each a tuple of conditions to be ANDed: every event of the
    rule satisfies one alternative. ``[]`` means the rule cannot match this event ID; ``None``
    that nothing useful is implied (any event could match).
    """
    k = node[0]
    if k == "true":
        return None
    if k == "false":
        return []
    if k == "and":
        parts = []
        for c in node[1]:
            r = implied(c, eid, fields)
            if r == []:
                return []
            if r is not None:
                parts.append(r)
        if not parts:
            return None
        acc: list[tuple] = [()]
        for alts in sorted(parts, key=len):
            nxt = [tuple(_uniq(a + b)) for a in acc for b in alts]
            if len(nxt) <= MAX_ALTS:              # dropping a conjunct only weakens the formula: still implied
                acc = _uniq(nxt)
        return None if acc == [()] else acc
    if k == "or":
        out = []
        for c in node[1]:
            r = implied(c, eid, fields)
            if r is None:
                return None
            out += r
        out = _uniq(out)
        return out if len(out) <= MAX_OR else None
    if k == "str":
        f, mode, lit = node[1], node[2], node[3]
        if f == "EventID" and mode == "eq" and lit.strip().isdigit():
            return None if int(lit) == eid else []
        if f not in fields or lit == "":
            return None
        return [(_cond(f, KIND_OP[mode], lit),)]
    if k == "num":
        if node[1] == "EventID":
            return None if node[2] == eid else []
        if node[1] not in fields:
            return None
        return [(_cond(node[1], "is", str(node[2])),)]
    if k == "glob":
        f, segs = node[1], node[3]
        lits = [s for s in segs if s not in (MULTI, SINGLE) and s]
        if f not in fields or not lits:
            return None
        conds = []
        if segs[0] not in (MULTI, SINGLE):
            conds.append(_cond(f, "begin with", segs[0]))
        if segs[-1] not in (MULTI, SINGLE):
            conds.append(_cond(f, "end with", segs[-1]))
        conds += [_cond(f, "contains", s) for s in lits]
        return [tuple(_uniq(conds))]
    return None                                     # negations, regex, CIDR, keywords…: nothing implied


def _spec(c: Condition) -> tuple:
    return (SPECIFICITY.get(c.op, 0), len(c.values[0]))


def guard(alts, avoid: set[str] = frozenset()) -> list[Condition] | None:
    """Conditions on one field whose disjunction every alternative implies (None if there is none).

    Fields in ``avoid`` (those the exclusion itself tests) come last: an exclusion ``E`` that implies
    the guard ``N`` would be narrowed to nothing. The most specific field wins among the rest.
    """
    if not alts:
        return None
    common = set.intersection(*[{c.field for c in a if c.op in NEGATE} for a in alts])
    best = None
    for f in sorted(common):
        pick = [max((c for c in a if c.field == f and c.op in NEGATE), key=_spec) for a in alts]
        pick = _uniq(pick)
        score = (f not in avoid, min(_spec(c) for c in pick), -len(pick))
        if best is None or score > best[0]:
            best = (score, pick)
    return best[1] if best else None


def negations(conds: list[Condition]) -> list[Condition]:
    return [Condition(c.field, NEGATE[c.op], c.values, c.raw) for c in conds]


# ------------------------------------------------------------------------------------------ edits
@dataclass
class Edit:
    kind: str                                 # include | narrow | remove
    target: str                               # event type (include) or element id (narrow, remove)
    conditions: list[list[Condition]] = field(default_factory=list)   # include: alternatives; narrow: [NOT N]
    rules: list[str] = field(default_factory=list)                   # rule ids the edit is for

    def to_json(self) -> dict:
        return {"kind": self.kind, "target": self.target, "rules": sorted(self.rules),
                "conditions": [[c.text() for c in alt] for alt in self.conditions]}


def _xml_condition(c: Condition) -> ET.Element:
    el = ET.Element(c.field, {"condition": c.op})
    el.text = c.raw
    return el


def _xml_element(conds: list[Condition], name: str | None = None) -> ET.Element:
    if len(conds) == 1:
        el = _xml_condition(conds[0])
    else:
        el = ET.Element("Rule", {"groupRelation": "and"})
        el.extend(_xml_condition(c) for c in conds)
    if name:
        el.set("name", name)
    return el


def apply(root: ET.Element, edits: list[Edit]) -> None:
    """Apply edits to a configuration tree in place (element ids refer to the tree before the edits)."""
    nodes = element_nodes(root)
    removed: set[int] = set()
    for e in edits:
        if e.kind == "include":
            continue
        evf, el, rel = nodes[e.target]
        negs = e.conditions[0]
        if e.kind == "remove":
            # a single rule of an OR filter goes; an AND / per-field filter is emptied (it then drops nothing)
            for x in ([el] if rel == "or" else [c for c in evf if isinstance(c.tag, str)]):
                if id(x) not in removed:
                    evf.remove(x)
                    removed.add(id(x))
            continue
        if rel != "or":                             # AND / per-field filter: one more conjunct for the filter
            evf.append(_xml_element(negs))
            continue
        if el.tag == "Rule" and (el.get("groupRelation") or "and").lower() == "and":
            el.extend(_xml_condition(c) for c in negs)
        elif el.tag == "Rule":                      # (c1 OR c2) AND NOT N = (c1 AND NOT N) OR (c2 AND NOT N)
            pos = list(evf).index(el)
            evf.remove(el)
            for i, child in enumerate(c for c in el if isinstance(c.tag, str)):
                new = ET.Element("Rule", {"groupRelation": "and"})
                if el.get("name"):
                    new.set("name", el.get("name"))
                new.append(copy.deepcopy(child))
                new.extend(_xml_condition(c) for c in negs)
                evf.insert(pos + i, new)
        else:
            pos = list(evf).index(el)
            evf.remove(el)
            new = ET.Element("Rule", {"groupRelation": "and"})
            if el.get("name"):
                new.set("name", el.get("name"))
                del el.attrib["name"]
            new.append(el)
            new.extend(_xml_condition(c) for c in negs)
            evf.insert(pos, new)
    ef = root.find("EventFiltering")
    for e in edits:
        if e.kind == "include":
            group = ET.SubElement(ef, "RuleGroup", {"name": "", "groupRelation": "or"})
            flt = ET.SubElement(group, e.target, {"onmatch": "include"})
            for alt in e.conditions:
                flt.append(_xml_element(alt, "blindspots patch"))


def plan(cfg, rules: list, verdicts: dict) -> tuple[list[Edit], dict[str, str]]:
    """Edits for the dead rules of one round, and the rules no edit can help (id -> reason).

    Per dead event ID: when an include filter (or a type that is not logged) blocks it, add include
    rules implied by the rule; otherwise, or when no include can be derived, narrow each exclusion
    in the proof, or remove it when no guard exists.
    """
    elements, owner = {}, {}
    for _, f, e in cfg.elements():
        elements[e.eid] = e
        # an AND / per-field exclusion filter is edited as a whole, under its first element's id
        owner[e.eid] = e.eid if f.relation == "or" else f.elements[0].eid
    tested: dict[str, set[str]] = {}
    for eid, e in elements.items():
        tested.setdefault(owner[eid], set()).update(e.fields)
    includes: dict[str, Edit] = {}
    narrow: dict[str, Edit] = {}
    stuck: dict[str, str] = {}
    for rule in rules:
        v = verdicts[rule.rule_id]
        if v.status != "dead":
            continue
        helped = False
        for eid, core in sorted(v.cores.items()):
            tag = ID_TAG[eid]
            alts = implied(rule.node, eid, SCHEMA[tag])
            blocked_by_include = any(c in ("not-configured", "disabled") or c.endswith(":include") for c in core)
            if blocked_by_include and alts:
                ed = includes.setdefault(tag, Edit("include", tag))
                ed.conditions = [list(x) for x in _uniq([tuple(c) for c in ed.conditions] + list(alts))]
                ed.rules.append(rule.rule_id)
                helped = True
                continue
            for el in _uniq(owner[c] for c in core if c in owner):
                n = guard(alts, tested[el]) if alts else None
                ed = narrow.get(el)
                if ed is None:
                    ed = narrow[el] = Edit("narrow" if n else "remove", el, [[]])
                if not n:
                    ed.kind, ed.conditions = "remove", [[]]
                elif ed.kind == "narrow":
                    ed.conditions[0] = _uniq(ed.conditions[0] + negations(n))
                ed.rules.append(rule.rule_id)
                helped = True
        if not helped:
            stuck[rule.rule_id] = "no include rule implied by the rule"
    edits = [narrow[k] for k in sorted(narrow)] + [includes[k] for k in sorted(includes)]
    return edits, stuck


@dataclass
class Repair:
    edits: list[Edit]
    rounds: int
    before: int
    after: int
    still_dead: list[str]
    stuck: dict[str, str]
    xml: bytes

    def summary(self) -> dict:
        added = sum(len(e.conditions) for e in self.edits if e.kind == "include")
        return {"dead_before": self.before, "dead_after": self.after, "rounds": self.rounds,
                "include_rules_added": added, "tags_enabled": sorted({e.target for e in self.edits
                                                                      if e.kind == "include"}),
                "still_dead": sorted(self.still_dead), "stuck": dict(sorted(self.stuck.items()))}


def repair(tree: ET.ElementTree, name: str, rules: list, check, max_rounds: int = 4) -> Repair:
    """Patch a configuration until its dead rules (among ``rules``) are alive or no edit helps.

    ``check(cfg, rules) -> {rule_id: Verdict}`` runs the analyzer on a configuration.
    """
    root = copy.deepcopy(tree.getroot())
    all_edits: list[Edit] = []
    cfg = parse_root(root, name)
    verdicts = check(cfg, rules)
    dead = [r for r in rules if verdicts[r.rule_id].status == "dead"]
    before = len(dead)
    stuck: dict[str, str] = {}
    rounds = 0
    while dead and rounds < max_rounds:
        edits, stuck_now = plan(cfg, dead, verdicts)
        stuck.update(stuck_now)
        if not edits:
            break
        rounds += 1
        apply(root, edits)
        all_edits += edits
        cfg = parse_root(root, name)
        verdicts = check(cfg, dead)
        dead = [r for r in dead if verdicts[r.rule_id].status == "dead"]
    for r in rules:
        if r.rule_id in stuck and r not in dead:
            del stuck[r.rule_id]
    ET.indent(root, space="  ")
    xml = ET.tostring(root, encoding="utf-8")
    return Repair(all_edits, rounds, before, len(dead), [r.rule_id for r in dead], stuck, xml)
