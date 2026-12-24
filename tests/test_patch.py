import random
import re
import xml.etree.ElementTree as ET

from blindspots.ir import evaluate, lower_view
from blindspots.patch import guard, implied, repair
from blindspots.sigma import MULTI, glob_leaf
from blindspots.smt import Analyzer
from blindspots.sysmon import parse_root

FIELDS = frozenset({"Image", "CommandLine", "ParentImage"})
ALPHABET = "ab\\."


def lit(rng, n=3):
    return "".join(rng.choice(ALPHABET) for _ in range(rng.randrange(1, n + 1)))


def leaf(rng):
    f = rng.choice(sorted(FIELDS) + ["Other"])
    r = rng.random()
    if r < 0.15:
        segs = (lit(rng, 2), MULTI, lit(rng, 2))
        return glob_leaf(f, segs[rng.randrange(2):])
    if r < 0.2:
        return ("re", f, re.compile(re.escape(lit(rng))))
    return ("str", f, rng.choice(["eq", "prefix", "suffix", "contains"]), lit(rng), False)


def formula(rng, depth=3):
    if depth == 0 or rng.random() < 0.3:
        return leaf(rng)
    op = rng.choice(["and", "or", "or", "not"])
    if op == "not":
        return ("not", formula(rng, depth - 1))
    return (op, [formula(rng, depth - 1) for _ in range(rng.randrange(2, 4))])


def holds(alt, ev):
    return all(c.test(ev.get(c.field)) for c in alt)


def test_implied_and_guard_are_implied_by_the_rule():
    rng = random.Random(3)
    checked = 0
    for _ in range(600):
        node = formula(rng)
        alts = implied(node, 1, FIELDS)
        g = guard(alts) if alts else None
        for _ in range(60):
            ev = {"EventID": 1, **{f: lit(rng, 5) for f in sorted(FIELDS) + ["Other"]}}
            if not evaluate(node, ev, lower_view(ev)):
                continue
            checked += 1
            assert alts is None or any(holds(a, ev) for a in alts), (node, ev)
            assert g is None or any(c.test(ev.get(c.field)) for c in g), (node, ev)
    assert checked > 3000


CONFIG = r"""<Sysmon schemaversion="4.90">
  <!-- licence header that must survive -->
  <EventFiltering>
    <RuleGroup name="" groupRelation="or">
      <ProcessCreate onmatch="exclude">
        <ParentImage condition="end with">\updater.exe</ParentImage>
        <Rule groupRelation="or">
          <CommandLine condition="contains">--silent</CommandLine>
          <CommandLine condition="contains">/quiet</CommandLine>
        </Rule>
      </ProcessCreate>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <ImageLoad onmatch="include"/>
    </RuleGroup>
  </EventFiltering>
</Sysmon>"""


class R:
    def __init__(self, rid, node, eids):
        self.rule_id, self.node, self.event_ids = rid, node, eids


RULES = [
    # killed by the ParentImage exclusion: narrowed on another field
    R("child-of-updater", ("and", [("str", "ParentImage", "suffix", "\\updater.exe", False),
                                   ("str", "Image", "suffix", "\\cmd.exe", False)]), (1,)),
    # killed by the OR compound: split into two AND rules, each narrowed
    R("silent-installer", ("and", [("str", "CommandLine", "contains", "--silent", False),
                                   ("str", "Image", "suffix", "\\msiexec.exe", False)]), (1,)),
    # ImageLoad has an empty include: an include is added
    R("dll", ("or", [("str", "ImageLoaded", "suffix", "\\evil.dll", False),
                     ("str", "ImageLoaded", "suffix", "\\bad.dll", False)]), (7,)),
    # keyword-only, on a type the configuration does not log: nothing to derive an include from
    R("keyword", ("kw", ("str", "*", "contains", "mimikatz", False)), (11,)),
    R("alive", ("str", "Image", "suffix", "\\powershell.exe", False), (1,)),
]


def check(cfg, rules):
    an = Analyzer(cfg)
    return {r.rule_id: an.check(r) for r in rules}


def test_repair_revives_dead_rules_and_only_adds_events():
    tree = ET.ElementTree(ET.fromstring(CONFIG, parser=ET.XMLParser(target=ET.TreeBuilder(insert_comments=True))))
    base = parse_root(tree.getroot(), "toy")
    rep = repair(tree, "toy", RULES, check)
    assert rep.before == 4 and rep.after == 1 and rep.still_dead == ["keyword"]
    assert set(rep.stuck) == {"keyword"}
    assert b"licence header that must survive" in rep.xml
    patched = parse_root(ET.fromstring(rep.xml), "toy+patch")
    kinds = sorted(e.kind for e in rep.edits)
    assert kinds == ["include", "narrow", "narrow"]
    after = check(patched, RULES)
    assert [after[r.rule_id].status != "dead" for r in RULES] == [True, True, True, False, True]
    rng = random.Random(9)
    for _ in range(5000):
        ev = {"EventID": rng.choice([1, 7]),
              "Image": rng.choice(["c:\\x\\cmd.exe", "c:\\x\\msiexec.exe", "c:\\x\\a.exe"]),
              "ParentImage": rng.choice(["c:\\p\\updater.exe", "c:\\p\\explorer.exe"]),
              "CommandLine": rng.choice(["x --silent", "x /quiet", "x"]),
              "ImageLoaded": rng.choice(["c:\\w\\evil.dll", "c:\\w\\ok.dll"])}
        assert not base.logged(ev) or patched.logged(ev)            # monotone
        if ev["EventID"] == 1 and ev["ParentImage"].endswith("updater.exe") and not ev["Image"].endswith("cmd.exe"):
            assert not patched.logged(ev)                            # the narrowed exclusion still drops these
