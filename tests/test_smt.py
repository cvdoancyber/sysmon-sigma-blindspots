"""The propositional decision procedure against Z3's theory of strings, and the emulator against the encoding."""

import random

import pytest
import z3

from blindspots.sigma import MULTI
from blindspots.smt import Analyzer, Atoms, Encoder, atom_indices, close
from blindspots.sysmon import Condition, Element, Filter, SysmonConfig

ALPHABET = "ab\\."
FIELDS = ("Image", "CommandLine")


def rand_lit(rng, n=3):
    return "".join(rng.choice(ALPHABET) for _ in range(rng.randrange(1, n + 1)))


def rand_leaf(rng):
    f = rng.choice(FIELDS)
    kind = rng.choice(["eq", "pre", "suf", "con", "con", "glob"])
    if kind == "glob":
        segs = []
        for _ in range(rng.randrange(1, 4)):
            segs.append(rand_lit(rng, 2))
            segs.append(MULTI)
        if rng.random() < 0.5:
            segs = [MULTI] + segs
        if rng.random() < 0.5 and segs[-1] == MULTI:
            segs.pop()
        return (f, "glob", tuple(segs))
    return (f, kind, rand_lit(rng))


def rand_formula(rng, depth=3, pos=True):
    """A random formula as a tuple tree; wildcard patterns only in positive position (as in the encoder)."""
    if depth == 0 or rng.random() < 0.3:
        leaf = rand_leaf(rng)
        while leaf[1] == "glob" and not pos:
            leaf = rand_leaf(rng)
        return ("leaf", leaf)
    op = rng.choice(["and", "or", "not"])
    if op == "not":
        return ("not", rand_formula(rng, depth - 1, not pos))
    return (op, [rand_formula(rng, depth - 1, pos) for _ in range(rng.randrange(2, 4))])


def to_atoms(t, atoms):
    if t[0] == "leaf":
        return atoms.var(t[1])
    if t[0] == "not":
        return z3.Not(to_atoms(t[1], atoms))
    parts = [to_atoms(c, atoms) for c in t[1]]
    return z3.And(parts) if t[0] == "and" else z3.Or(parts)


def to_strings(t, svars):
    if t[0] == "leaf":
        f, kind, lit = t[1]
        s = svars[f]
        if kind == "eq":
            return s == z3.StringVal(lit)
        if kind == "pre":
            return z3.PrefixOf(z3.StringVal(lit), s)
        if kind == "suf":
            return z3.SuffixOf(z3.StringVal(lit), s)
        if kind == "con":
            return z3.Contains(s, z3.StringVal(lit))
        rs = z3.ReSort(z3.StringSort())
        parts = [z3.Full(rs) if seg == MULTI else z3.Re(z3.StringVal(seg)) for seg in lit]
        return z3.InRe(s, parts[0] if len(parts) == 1 else z3.Concat(*parts))
    if t[0] == "not":
        return z3.Not(to_strings(t[1], svars))
    parts = [to_strings(c, svars) for c in t[1]]
    return z3.And(parts) if t[0] == "and" else z3.Or(parts)


def rand_conjunction(rng):
    """Literals on one or two fields with random signs: where the pairwise string tests do the work."""
    lits = []
    for _ in range(rng.randrange(2, 7)):
        leaf = rand_leaf(rng)
        neg = leaf[1] != "glob" and rng.random() < 0.4
        lits.append(("not", ("leaf", leaf)) if neg else ("leaf", leaf))
    return ("and", lits)


def test_procedure_agrees_with_z3_string_theory():
    rng = random.Random(11)
    svars = {f: z3.String(f"s_{f}") for f in FIELDS}
    agree = sat = 0
    for k in range(400):
        t = rand_formula(rng) if k % 2 else rand_conjunction(rng)
        atoms = Atoms()
        s1 = z3.Solver()
        f1 = to_atoms(t, atoms)
        s1.add(f1)
        close(atoms, atom_indices(f1), set(), s1)
        r1 = s1.check()
        s2 = z3.Solver()
        s2.set("timeout", 20000)
        s2.add(to_strings(t, svars))
        r2 = s2.check()
        if r2 == z3.unknown:
            continue
        assert r1 == r2, t
        agree += 1
        sat += r1 == z3.sat
    assert agree > 350 and sat > 80 and agree - sat > 80


def rand_condition(rng):
    f = rng.choice(FIELDS)
    op = rng.choice(["is", "is not", "contains", "excludes", "begin with", "not begin with", "end with",
                     "not end with", "image", "contains any", "contains all", "excludes any", "excludes all",
                     "is any"])
    if op in ("contains any", "contains all", "excludes any", "excludes all", "is any"):
        vals = tuple(rand_lit(rng) for _ in range(rng.randrange(1, 4)))
        return Condition(f, op, vals, ";".join(vals))
    v = rand_lit(rng)
    return Condition(f, op, (v,), v)


def rand_config(rng):
    filters = []
    n = 0
    for onmatch in rng.sample(["include", "exclude"], rng.randrange(1, 3)):
        rel = rng.choice(["or", "or", "and", "fields"])
        elements = []
        for _ in range(rng.randrange(0, 4)):
            n += 1
            if rng.random() < 0.3:
                elements.append(Element(f"e{n}", rng.choice(["and", "or"]),
                                        [rand_condition(rng) for _ in range(2)], compound=True))
            else:
                elements.append(Element(f"e{n}", "or", [rand_condition(rng)]))
        filters.append(Filter("ProcessCreate", onmatch, rel, elements))
    return SysmonConfig("rand", "4.90", {"ProcessCreate": filters})


def truth(atoms, key, ev):
    f, kind, lit = key
    v = (ev.get(f) or "").lower()
    if kind == "eq":
        return v == lit
    if kind == "pre":
        return v.startswith(lit)
    if kind == "suf":
        return v.endswith(lit)
    return lit in v


def test_encoded_filters_match_the_emulator():
    rng = random.Random(5)
    checked = 0
    for _ in range(300):
        cfg = rand_config(rng)
        enc = Encoder(Atoms())
        incs, excs = cfg.includes("ProcessCreate"), cfg.excludes("ProcessCreate")
        parts = [z3.Not(z3.Or([enc.filter(f) for f in excs]))] if excs else []
        if incs:
            parts.append(z3.Or([enc.filter(f) for f in incs]))
        logged = z3.And(parts) if parts else z3.BoolVal(True)
        for _ in range(20):
            ev = {"EventID": 1, **{f: rand_lit(rng, 5) for f in FIELDS}}
            subst = [(enc.atoms.vars[i], z3.BoolVal(truth(enc.atoms, enc.atoms.keys[i], ev)))
                     for i in atom_indices(logged)]
            val = z3.is_true(z3.simplify(z3.substitute(logged, *subst))) if subst else \
                z3.is_true(z3.simplify(logged))
            assert val == cfg.logged(ev), (cfg, ev)
            checked += 1
    assert checked == 6000


class R:
    """A minimal rule object for the analyzer."""

    def __init__(self, node, eids=(1,)):
        self.node, self.event_ids = node, eids


@pytest.fixture
def cfg():
    exclude = Filter("ProcessCreate", "exclude", "or", [
        Element("ProcessCreate/exclude#1", "or", [Condition("Image", "end with", ("\\backup.exe",), "\\backup.exe")]),
        Element("ProcessCreate/exclude#2", "or", [Condition("CommandLine", "contains", ("-quiet",), "-quiet")]),
    ])
    include = Filter("NetworkConnect", "include", "or", [
        Element("NetworkConnect/include#1", "or", [Condition("Image", "end with", ("\\powershell.exe",), "x")]),
    ])
    return SysmonConfig("toy", "4.90", {"ProcessCreate": [exclude], "NetworkConnect": [include],
                                        "ImageLoad": [Filter("ImageLoad", "include", "or", [])]})


def test_analyzer_classes(cfg):
    an = Analyzer(cfg)
    dead = an.check(R(("str", "Image", "suffix", "\\backup.exe", False)))
    assert dead.status == "dead" and dead.causes == ["exclude"] and dead.elements == ["ProcessCreate/exclude#1"]
    both = an.check(R(("and", [("str", "Image", "suffix", "\\tool.exe", False),
                               ("not", ("str", "CommandLine", "contains", "-quiet", False))])))
    assert both.status == "covered"                       # every event of the rule escapes both exclusions
    part = an.check(R(("str", "Image", "suffix", "\\tool.exe", False)))
    assert part.status == "partial" and part.exposed and not part.gap
    net = an.check(R(("str", "Image", "suffix", "\\certutil.exe", False), (3,)))
    assert net.status == "dead" and net.causes == ["include"]
    ps = an.check(R(("str", "Image", "contains", "powershell", False), (3,)))
    assert ps.status == "partial" and ps.gap
    assert an.check(R(("str", "ImageLoaded", "suffix", ".dll", False), (7,))).causes == ["disabled"]
    assert an.check(R(("str", "TargetFilename", "suffix", ".exe", False), (11,))).causes == ["not-configured"]
    contradictory = an.check(R(("and", [("str", "Image", "eq", "a", False), ("str", "Image", "eq", "b", False)])))
    assert contradictory.status == "rule-unsat"
