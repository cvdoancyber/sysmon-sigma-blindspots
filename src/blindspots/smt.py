"""Static liveness check of Sigma rules under a Sysmon configuration.

A rule is *alive* under a configuration when some event satisfies both the rule and
the configuration's filter for one of the rule's event IDs; otherwise it is *dead*: no
event it could alert on is ever logged.

Model. Each field holds a lower-case string (Sigma and Sysmon compare case-insensitively);
fields are independent and otherwise unconstrained, so the model contains every real
event. Numeric fields are assumed to be logged as plain decimal strings, as Sysmon writes
them.

Decision procedure. Both sides are Boolean combinations of *string atoms* on one field:
``eq c``, ``prefix c``, ``suffix c``, ``contains c`` and positive wildcard patterns. A set
of such literals on one field is satisfiable exactly when it passes pairwise tests (two
prefixes on one chain, a positive literal implying another, two different constants…):
if it does, ``P + ω + c1 + ω + … + ω + S`` is a witness, where ``P`` and ``S`` are the
longest required prefix and suffix, the ``ci`` the required substrings and pattern
segments, and ``ω`` a character that no literal contains (see ``docs/METHOD.md``). The
query is therefore propositional: atoms become Boolean variables, the pairwise tests
become clauses, and Z3 solves the result as a SAT problem, with unsatisfiable cores
naming the configuration rules responsible. ``tests/test_smt.py`` checks the procedure
against Z3's theory of strings on random instances.

Soundness of "dead". A Sigma leaf outside the fragment (regular expressions, CIDR,
numeric comparisons, field references, keyword searches, ``exists``, ``?`` wildcards, a
wildcard pattern under a negation) becomes a fresh Boolean, free to take either value; a
case-sensitive leaf keeps its case-insensitive encoding where it occurs positively and is
free where it is negated. The encoded rule admits every event the real rule admits, the
encoded filter is exact, and an unsatisfiable query proves the rule dead.
"""

from __future__ import annotations

import fnmatch
import re
from collections import defaultdict
from dataclasses import dataclass, field

import z3

from .sysmon import ID_TAG, UNFILTERED, Condition, Element, Filter, SysmonConfig

RLIMIT = 50_000_000           # Z3 resource limit per query: deterministic, unlike a time limit


def _mult():
    from .sigma import MULTI, SINGLE
    return MULTI, SINGLE


class Atoms:
    """Global registry of string atoms (field, kind, literal); a pattern's literal is its segment tuple."""

    def __init__(self):
        self.index: dict[tuple, int] = {}
        self.keys: list[tuple] = []
        self.vars: list[z3.BoolRef] = []

    def var(self, key: tuple) -> z3.BoolRef:
        i = self.index.get(key)
        if i is None:
            i = self.index[key] = len(self.keys)
            self.keys.append(key)
            self.vars.append(z3.Bool(f"a{i}"))
        return self.vars[i]

    def derived(self, key: tuple) -> list[tuple]:
        """Atoms a wildcard pattern implies: its fixed prefix and suffix, each of its segments."""
        if key[1] != "glob":
            return []
        multi, _ = _mult()
        segs = key[2]
        out = []
        if segs and segs[0] != multi:
            out.append((key[0], "pre", segs[0]))
        if segs and segs[-1] != multi:
            out.append((key[0], "suf", segs[-1]))
        out += [(key[0], "con", s) for s in segs if s != multi]
        return [d for d in out if d[2] != ""]


def _glob_match(segs, value: str) -> bool:
    multi, _ = _mult()
    pat = "".join("*" if s == multi else s.replace("[", "[[]").replace("*", "[*]").replace("?", "[?]")
                  for s in segs)
    return fnmatch.fnmatchcase(value, pat)


class _Names:
    n = 0

    @classmethod
    def fresh(cls, stem: str) -> z3.BoolRef:
        cls.n += 1
        return z3.Bool(f"{stem}{cls.n}")


def _trie_clauses(lits: dict[str, z3.BoolRef], eqs: dict[str, z3.BoolRef], reverse: bool) -> list:
    """Clauses making the ``lits`` (string -> "the value ends / begins with it") consistent.

    A trie over the literals (reversed for suffixes): a node's variable implies its parent's, and at a
    branching node at most one branch holds. A constant ``eq`` reaches its own node and no deeper one.
    Size linear in the number of literals.
    """
    root: dict = {}
    ends: dict[int, z3.BoolRef] = {}
    nodes: dict[int, dict] = {}

    def insert(text: str) -> dict:
        node = root
        for ch in (text[::-1] if reverse else text):
            node = node.setdefault(ch, {})
        return node

    for text, v in lits.items():
        node = insert(text)
        ends[id(node)] = v
        nodes[id(node)] = node
    eq_nodes = {}
    for text in eqs:
        node = insert(text)
        eq_nodes[text] = node
        if id(node) not in ends:
            ends[id(node)] = _Names.fresh("t")
            nodes[id(node)] = node
    out = []

    def key_below(node: dict) -> dict:
        while id(node) not in ends and len(node) == 1:
            node = next(iter(node.values()))
        return node

    def var_of(node: dict) -> z3.BoolRef:
        v = ends.get(id(node))
        if v is None:
            v = ends[id(node)] = _Names.fresh("t")
            nodes[id(node)] = node
        return v

    stack = [(root, None)]
    while stack:
        node, parent_var = stack.pop()
        branches = [key_below(child) for _, child in sorted(node.items())]
        bvars = [var_of(b) for b in branches]
        for b, bv in zip(branches, bvars, strict=True):
            if parent_var is not None:
                out.append(z3.Implies(bv, parent_var))
            stack.append((b, bv))
        if len(bvars) > 1:
            out.append(z3.AtMost(*bvars, 1))
    for text, v in eqs.items():
        node = eq_nodes[text]
        out.append(z3.Implies(v, ends[id(node)]))
        for _, child in sorted(node.items()):
            out.append(z3.Implies(v, z3.Not(var_of(key_below(child)))))
    return out


def field_clauses(atoms: Atoms, idx: list[int], new: set[int] | None) -> list:
    """Clauses that make the atoms of one field consistent with string semantics.

    ``new``: when given, the clauses already in force for the other atoms of ``idx`` are not repeated,
    except the linear-size trie and at-most-one constraints, which are rebuilt over all of ``idx``.
    """
    keys = atoms.keys
    eq = {keys[i][2]: atoms.vars[i] for i in idx if keys[i][1] == "eq"}
    pre = {keys[i][2]: atoms.vars[i] for i in idx if keys[i][1] == "pre"}
    suf = {keys[i][2]: atoms.vars[i] for i in idx if keys[i][1] == "suf"}
    con = [(keys[i][2], atoms.vars[i], i) for i in idx if keys[i][1] == "con"]
    globs = [(keys[i][2], atoms.vars[i], i) for i in idx if keys[i][1] == "glob"]
    touched = new is None or any(keys[i][1] in ("eq", "pre") for i in new)
    out = []
    if touched and (pre or eq):
        out += _trie_clauses(pre, eq, reverse=False)
    if (new is None or any(keys[i][1] in ("eq", "suf") for i in new)) and (suf or eq):
        out += _trie_clauses(suf, eq, reverse=True)
    if len(eq) > 1 and (new is None or any(keys[i][1] == "eq" for i in new)):
        out.append(z3.AtMost(*eq.values(), 1))
    eq_i = [(keys[i][2], atoms.vars[i], i) for i in idx if keys[i][1] == "eq"]
    ps_i = [(keys[i][2], atoms.vars[i], i) for i in idx if keys[i][1] in ("pre", "suf")]

    def fresh_pair(i, j):
        return new is None or i in new or j in new

    for lb, vb, j in con:                      # anything containing b implies "contains b"
        for la, va, i in eq_i:
            if fresh_pair(i, j):
                out.append(z3.Implies(va, vb if lb in la else z3.Not(vb)))
        for la, va, i in ps_i + con:
            if i != j and lb in la and fresh_pair(i, j):
                out.append(z3.Implies(va, vb))
    for segs, vg, j in globs:
        for la, va, i in eq_i:
            if fresh_pair(i, j):
                out.append(z3.Implies(va, vg if _glob_match(segs, la) else z3.Not(vg)))
    return out


class Encoder:
    """Encode Sysmon filters and Sigma rules as Boolean formulas over string atoms."""

    def __init__(self, atoms: Atoms):
        self.atoms = atoms
        self._fresh = 0
        self.inexact = 0

    def atom(self, f: str, kind: str, lit) -> z3.BoolRef:
        if kind in ("pre", "suf", "con") and lit == "":
            return z3.BoolVal(True)
        return self.atoms.var((f, kind, lit))

    def fresh(self) -> z3.BoolRef:
        self._fresh += 1
        self.inexact += 1
        return z3.Bool(f"free{self._fresh}")

    # ---------------------------------------------------------------- Sysmon
    def condition(self, c: Condition) -> z3.BoolRef:
        f, vals, op = c.field, c.values, c.op
        x = vals[0]
        if op == "is":
            return self.atom(f, "eq", x)
        if op == "is not":
            return z3.Not(self.atom(f, "eq", x))
        if op == "is any":
            return z3.Or([self.atom(f, "eq", v) for v in vals])
        if op == "contains":
            return self.atom(f, "con", x)
        if op == "contains any":
            return z3.Or([self.atom(f, "con", v) for v in vals])
        if op == "contains all":
            return z3.And([self.atom(f, "con", v) for v in vals])
        if op == "excludes":
            return z3.Not(self.atom(f, "con", x))
        if op == "excludes any":
            return z3.Or([z3.Not(self.atom(f, "con", v)) for v in vals])
        if op == "excludes all":
            return z3.And([z3.Not(self.atom(f, "con", v)) for v in vals])
        if op == "begin with":
            return self.atom(f, "pre", x)
        if op == "not begin with":
            return z3.Not(self.atom(f, "pre", x))
        if op == "end with":
            return self.atom(f, "suf", x)
        if op == "not end with":
            return z3.Not(self.atom(f, "suf", x))
        if op == "image":
            if "\\" in x:
                return self.atom(f, "eq", x)
            return z3.Or(self.atom(f, "eq", x), self.atom(f, "suf", "\\" + x))
        # lexicographic comparisons: outside the fragment (none of the studied configurations uses them)
        return self.fresh()

    def element(self, e: Element) -> z3.BoolRef:
        if not e.conditions:
            return z3.BoolVal(False)
        parts = [self.condition(c) for c in e.conditions]
        return z3.And(parts) if e.relation == "and" else z3.Or(parts)

    def filter(self, f: Filter) -> z3.BoolRef:
        if not f.elements:
            return z3.BoolVal(False)
        if f.relation == "and":
            return z3.And([self.element(e) for e in f.elements])
        if f.relation == "fields":
            return z3.And([z3.Or([self.element(e) for e in g]) for g in f.field_groups()])
        return z3.Or([self.element(e) for e in f.elements])

    # ---------------------------------------------------------------- Sigma
    def rule(self, node, eid: int, pos: bool = True) -> z3.BoolRef:
        k = node[0]
        if k == "and":
            return z3.And([self.rule(c, eid, pos) for c in node[1]])
        if k == "or":
            return z3.Or([self.rule(c, eid, pos) for c in node[1]])
        if k == "not":
            return z3.Not(self.rule(node[1], eid, not pos))
        if k == "true":
            return z3.BoolVal(True)
        if k == "false":
            return z3.BoolVal(False)
        exact, weaker = self._leaf(node, eid, pos)
        if exact is not None:
            return exact
        if pos and weaker is not None:
            self.inexact += 1
            return weaker
        return self.fresh()

    def _leaf(self, node, eid: int, pos: bool):
        """(exact encoding or None, weaker encoding usable in positive position or None)."""
        k = node[0]
        if k == "str":
            f, mode, lit, cased = node[1], node[2], node[3], node[4]
            if f == "EventID" and mode == "eq" and lit.strip().isdigit():
                return z3.BoolVal(int(lit) == eid), None
            kind = {"eq": "eq", "prefix": "pre", "suffix": "suf", "contains": "con"}[mode]
            enc = self.atom(f, kind, lit.lower())
            return (None, enc) if cased and lit != lit.lower() else (enc, None)
        if k == "num":
            if node[1] == "EventID":
                return z3.BoolVal(node[2] == eid), None
            return self.atom(node[1], "eq", str(node[2])), None
        if k == "glob":
            multi, single = _mult()
            segs = tuple(s if s in (multi, single) else s.lower() for s in node[3])
            if single in segs or not pos:
                return None, None
            enc = self.atom(node[1], "glob", segs)
            cased = not (node[2].flags & re.IGNORECASE)
            return (None, enc) if cased else (enc, None)
        if k == "null":
            return self.atom(node[1], "eq", ""), None
        return None, None


def atom_indices(formula) -> set[int]:
    """Indices of the atoms (variables named a<i>) in a formula."""
    seen: set[int] = set()
    out: set[int] = set()
    stack = [formula]
    while stack:
        e = stack.pop()
        k = e.get_id()
        if k in seen:
            continue
        seen.add(k)
        if z3.is_const(e) and e.decl().kind() == z3.Z3_OP_UNINTERPRETED:
            name = e.decl().name()
            if name.startswith("a") and name[1:].isdigit():
                out.add(int(name[1:]))
        else:
            stack.extend(e.children())
    return out


def close(atoms: Atoms, new: set[int], old: set[int], solver) -> None:
    """Add to ``solver`` the derived atoms of ``new`` and the clauses relating them to each other and to ``old``."""
    todo = list(new)
    while todo:
        i = todo.pop()
        for d in atoms.derived(atoms.keys[i]):
            v = atoms.var(d)
            j = atoms.index[d]
            solver.add(z3.Implies(atoms.vars[i], v))
            if j not in new and j not in old:
                new.add(j)
                todo.append(j)
    by_field: dict[str, list[int]] = defaultdict(list)
    for i in new:
        by_field[atoms.keys[i][0]].append(i)
    old_by_field: dict[str, list[int]] = defaultdict(list)
    for i in old:
        old_by_field[atoms.keys[i][0]].append(i)
    clauses = []
    for f, idx in by_field.items():
        allidx = sorted(set(idx) | set(old_by_field.get(f, ())))
        clauses += field_clauses(atoms, allidx, None if not old else set(idx))
    if clauses:
        solver.add(*clauses)


@dataclass
class Verdict:
    status: str                       # covered | partial | dead | unknown | rule-unsat
    eids: dict[int, str] = field(default_factory=dict)       # per event ID: covered | partial | dead | not-configured
    causes: list[str] = field(default_factory=list)          # not-configured | disabled | include | exclude
    gap: bool = False                 # partial: some event of the rule matches no include filter
    exposed: bool = False             # partial: some event of the rule matches an exclusion
    elements: list[str] = field(default_factory=list)        # ids of the configuration rules in the proof
    inexact: int = 0                                          # leaves encoded as free or weakened
    cores: dict[int, list[str]] = field(default_factory=dict)  # per dead event ID: what blocks it


class TagContext:
    """Solver for one configuration and one event type: filter constraints behind selector literals."""

    def __init__(self, cfg: SysmonConfig, tag: str, enc: Encoder):
        self.cfg, self.tag, self.enc = cfg, tag, enc
        self.solver = z3.Solver()
        self.solver.set("unsat_core", True)
        self.solver.set("core.minimize", True)
        self.selectors: dict[str, list[str]] = {}
        self.assumptions: list[z3.BoolRef] = []
        self.include_sel = None
        self.disabled = False
        constraints = []
        incs = cfg.includes(tag)
        if incs:
            if all(not f.elements for f in incs):
                self.disabled = True                      # include with no rules: nothing logged
            sel = z3.Bool(f"sel_{tag}_include")
            constraints.append(z3.Implies(sel, z3.Or([enc.filter(f) for f in incs])))
            self.include_sel = sel
            self.assumptions.append(sel)
            self.selectors[str(sel)] = [f"{tag}:include"]
        n = 0
        for f in cfg.excludes(tag):
            if not f.elements:
                continue
            groups = [[e] for e in f.elements] if f.relation == "or" else [f.elements]
            for g in groups:
                n += 1
                sel = z3.Bool(f"sel_{tag}_x{n}")
                match = enc.element(g[0]) if len(g) == 1 else enc.filter(Filter(tag, "exclude", f.relation, g))
                constraints.append(z3.Implies(sel, z3.Not(match)))
                self.assumptions.append(sel)
                self.selectors[str(sel)] = [e.eid for e in g]
        self.solver.add(*constraints)
        self.base: set[int] = set()
        for c in constraints:
            self.base |= atom_indices(c)
        close(enc.atoms, self.base, set(), self.solver)
        # two more solvers: can an event of the rule miss every include (gap)? match an exclusion (exposed)?
        excl = [enc.filter(f) for f in cfg.excludes(tag) if f.elements]
        self.gap = self.exp = None
        if incs:
            self.gap = z3.Solver()
            self.gap.add(z3.Not(z3.Or([enc.filter(f) for f in incs])))
            close(enc.atoms, set(self.base), set(), self.gap)
        if excl:
            self.exp = z3.Solver()
            self.exp.add(z3.Or(excl))
            close(enc.atoms, set(self.base), set(), self.exp)

    def check(self, formula: z3.BoolRef) -> tuple[str, list[str]]:
        s = self.solver
        s.push()
        s.set("rlimit", RLIMIT)
        s.add(formula)
        mine = atom_indices(formula) - self.base
        close(self.enc.atoms, mine, self.base, s)
        r = s.check(*self.assumptions)
        core: list[str] = []
        if r == z3.unsat:
            for lit in s.unsat_core():
                core.extend(self.selectors.get(str(lit), []))
        s.pop()
        return ("alive" if r == z3.sat else "dead" if r == z3.unsat else "unknown"), core

    def _sat(self, s, formula) -> str:
        if s is None:
            return "unsat"
        s.push()
        s.set("rlimit", RLIMIT)
        s.add(formula)
        close(self.enc.atoms, atom_indices(formula) - self.base, self.base, s)
        r = s.check()
        s.pop()
        return "sat" if r == z3.sat else "unsat" if r == z3.unsat else "unknown"

    def coverage(self, formula: z3.BoolRef) -> tuple[str, bool, bool]:
        """(covered | partial | unknown, some rule event misses every include, some matches an exclusion)."""
        gap, exp = self._sat(self.gap, formula), self._sat(self.exp, formula)
        if "unknown" in (gap, exp):
            return "unknown", gap == "sat", exp == "sat"
        return ("covered" if gap == exp == "unsat" else "partial"), gap == "sat", exp == "sat"


def rule_event_ids(rule) -> tuple[int, ...]:
    """The Sysmon event IDs a rule can match: from its logsource, else from its own EventID conditions."""
    if rule.event_ids:
        return tuple(rule.event_ids)
    from .ir import required_ints
    ids = required_ints(rule.node, "EventID")
    if ids:
        return tuple(sorted(ids))
    return tuple(sorted(set(ID_TAG) | set(UNFILTERED)))


class Analyzer:
    """Liveness of Sigma rules under one Sysmon configuration (one solver per event type, reused)."""

    def __init__(self, cfg: SysmonConfig, atoms: Atoms | None = None):
        self.cfg = cfg
        self.enc = Encoder(atoms or Atoms())
        self.contexts: dict[str, TagContext] = {}

    def _ctx(self, tag: str) -> TagContext:
        ctx = self.contexts.get(tag)
        if ctx is None:
            ctx = self.contexts[tag] = TagContext(self.cfg, tag, self.enc)
        return ctx

    def alone(self, formula) -> str:
        s = z3.Solver()
        s.set("rlimit", RLIMIT)
        s.add(formula)
        close(self.enc.atoms, atom_indices(formula), set(), s)
        r = s.check()
        return "sat" if r == z3.sat else "unsat" if r == z3.unsat else "unknown"

    def check(self, rule) -> Verdict:
        """Classify a rule: covered (every event it matches is logged), partial, or dead (none is)."""
        verdict = Verdict("dead")
        causes: set[str] = set()
        elements: list[str] = []
        statuses = []
        for eid in rule_event_ids(rule):
            before = self.enc.inexact
            formula = self.enc.rule(rule.node, eid)
            verdict.inexact = max(verdict.inexact, self.enc.inexact - before)
            tag = ID_TAG.get(eid)
            if eid in UNFILTERED or tag is None:
                st = "covered"
            elif not self.cfg.mentioned(tag) or self._ctx(tag).disabled:
                if self.alone(formula) == "unsat":
                    continue                              # the rule cannot match this event ID at all
                st = "not-configured" if not self.cfg.mentioned(tag) else "disabled"
                causes.add(st)
                verdict.cores[eid] = [st]
            else:
                ctx = self._ctx(tag)
                live, core = ctx.check(formula)
                if live == "alive":
                    st, gap, exp = ctx.coverage(formula)
                    verdict.gap |= gap
                    verdict.exposed |= exp
                elif live == "unknown":
                    st = "unknown"
                elif self.alone(formula) == "unsat":
                    continue
                else:
                    st = "dead"
                    verdict.cores[eid] = list(core) or [f"{tag}:include" if ctx.include_sel is not None else ""]
                    if not core:
                        causes.add("include" if ctx.include_sel is not None else "exclude")
                    for cid in core:
                        if cid.endswith(":include"):
                            causes.add("include")
                        else:
                            causes.add("exclude")
                            elements.append(cid)
            verdict.eids[eid] = st
            statuses.append(st)
        if not statuses:
            verdict.status = "rule-unsat"
        elif "unknown" in statuses:
            verdict.status = "unknown"
        elif all(x == "covered" for x in statuses):
            verdict.status = "covered"
        elif all(x in ("dead", "not-configured", "disabled") for x in statuses):
            verdict.status = "dead"
        else:
            verdict.status = "partial"
        if verdict.status == "dead":
            verdict.causes, verdict.elements = sorted(causes), sorted(set(elements))
        else:
            verdict.causes, verdict.elements, verdict.cores = [], [], {}
        if verdict.status != "partial":
            verdict.gap = verdict.exposed = False
        return verdict
