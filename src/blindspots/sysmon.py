"""Sysmon configuration files: parser and an exact emulator of their event filtering.

Semantics, as documented by Sysinternals (https://learn.microsoft.com/sysinternals/downloads/sysmon):

* every filter condition compares the event's field value case-insensitively;
* an event type may have an ``include`` and an ``exclude`` filter; "exclude matches
  take precedence": an event matching an exclude filter is dropped, otherwise it is
  logged if the type has no include filter or if an include filter matches;
* a filter's rules are combined by its ``RuleGroup``'s ``groupRelation`` (``or`` /
  ``and``); a ``<Rule groupRelation=…>`` element combines its own conditions; a
  filter outside any ``RuleGroup`` ORs the rules on one field and ANDs the fields
  (schema versions above 4.1; at 4.1 and below everything is ORed);
* a filter with no rules matches nothing: an empty include logs nothing, an empty
  exclude drops nothing;
* event IDs 4, 16 and 255 (service state, configuration change, error) cannot be
  filtered.

An event type that the configuration does not mention at all is treated as *not
configured* and not logged; the analysis reports such rules separately.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

TAG_IDS: dict[str, tuple[int, ...]] = {
    "ProcessCreate": (1,), "FileCreateTime": (2,), "NetworkConnect": (3,), "ProcessTerminate": (5,),
    "DriverLoad": (6,), "ImageLoad": (7,), "CreateRemoteThread": (8,), "RawAccessRead": (9,),
    "ProcessAccess": (10,), "FileCreate": (11,), "RegistryEvent": (12, 13, 14), "FileCreateStreamHash": (15,),
    "PipeEvent": (17, 18), "WmiEvent": (19, 20, 21), "DnsQuery": (22,), "FileDelete": (23,),
    "ClipboardChange": (24,), "ProcessTampering": (25,), "FileDeleteDetected": (26,),
    "FileBlockExecutable": (27,), "FileBlockShredding": (28,), "FileExecutableDetected": (29,),
}
ID_TAG = {i: t for t, ids in TAG_IDS.items() for i in ids}

_COMMON = ("RuleName", "UtcTime", "ProcessGuid", "ProcessId", "Image", "User")
# Event fields a filter may test, per event type (Sysmon schema 4.90, as listed by ``sysmon -s``).
SCHEMA: dict[str, frozenset[str]] = {t: frozenset(f) for t, f in {
    "ProcessCreate": _COMMON + ("FileVersion", "Description", "Product", "Company", "OriginalFileName",
                                "CommandLine", "CurrentDirectory", "LogonGuid", "LogonId", "TerminalSessionId",
                                "IntegrityLevel", "Hashes", "ParentProcessGuid", "ParentProcessId", "ParentImage",
                                "ParentCommandLine", "ParentUser"),
    "FileCreateTime": _COMMON + ("TargetFilename", "CreationUtcTime", "PreviousCreationUtcTime"),
    "NetworkConnect": _COMMON + ("Protocol", "Initiated", "SourceIsIpv6", "SourceIp", "SourceHostname",
                                 "SourcePort", "SourcePortName", "DestinationIsIpv6", "DestinationIp",
                                 "DestinationHostname", "DestinationPort", "DestinationPortName"),
    "ProcessTerminate": _COMMON,
    "DriverLoad": ("RuleName", "UtcTime", "ImageLoaded", "Hashes", "Signed", "Signature", "SignatureStatus"),
    "ImageLoad": _COMMON + ("ImageLoaded", "FileVersion", "Description", "Product", "Company", "OriginalFileName",
                            "Hashes", "Signed", "Signature", "SignatureStatus"),
    "CreateRemoteThread": ("RuleName", "UtcTime", "SourceProcessGuid", "SourceProcessId", "SourceImage",
                           "TargetProcessGuid", "TargetProcessId", "TargetImage", "NewThreadId", "StartAddress",
                           "StartModule", "StartFunction", "SourceUser", "TargetUser"),
    "RawAccessRead": _COMMON + ("Device",),
    "ProcessAccess": ("RuleName", "UtcTime", "SourceProcessGUID", "SourceProcessId", "SourceThreadId",
                      "SourceImage", "TargetProcessGUID", "TargetProcessId", "TargetImage", "GrantedAccess",
                      "CallTrace", "SourceUser", "TargetUser"),
    "FileCreate": _COMMON + ("TargetFilename", "CreationUtcTime"),
    "RegistryEvent": _COMMON + ("EventType", "TargetObject", "Details", "NewName"),
    "FileCreateStreamHash": _COMMON + ("TargetFilename", "CreationUtcTime", "Hash", "Contents"),
    "PipeEvent": _COMMON + ("EventType", "PipeName"),
    "WmiEvent": ("RuleName", "EventType", "UtcTime", "Operation", "User", "EventNamespace", "Name", "Query", "Type",
                 "Destination", "Consumer", "Filter"),
    "DnsQuery": _COMMON + ("QueryName", "QueryStatus", "QueryResults"),
    "FileDelete": _COMMON + ("TargetFilename", "Hashes", "IsExecutable", "Archived"),
    "ClipboardChange": _COMMON + ("Session", "ClientInfo", "Hashes", "Archived"),
    "ProcessTampering": _COMMON + ("Type",),
    "FileDeleteDetected": _COMMON + ("TargetFilename", "Hashes", "IsExecutable"),
    "FileBlockExecutable": _COMMON + ("TargetFilename", "Hashes"),
    "FileBlockShredding": _COMMON + ("TargetFilename", "Hashes", "IsExecutable"),
    "FileExecutableDetected": _COMMON + ("TargetFilename", "Hashes"),
}.items()}
UNFILTERED = (4, 16, 255)
LIST_OPS = {"is any", "contains any", "contains all", "excludes any", "excludes all"}
OPS = {"is", "is not", "is any", "contains", "contains any", "contains all", "excludes", "excludes any",
       "excludes all", "begin with", "not begin with", "end with", "not end with", "less than", "more than",
       "image"}


@dataclass(frozen=True)
class Condition:
    field: str
    op: str
    values: tuple[str, ...]          # lower-case; several only for the "… any / … all" operators
    raw: str                         # the value as written

    def text(self) -> str:
        return f"{self.field} {self.op} {self.raw}"

    def test(self, v: str | None) -> bool:
        s = (v or "").lower()
        op, vals = self.op, self.values
        x = vals[0] if vals else ""
        if op == "is":
            return s == x
        if op == "is not":
            return s != x
        if op == "is any":
            return s in vals
        if op == "contains":
            return x in s
        if op == "contains any":
            return any(y in s for y in vals)
        if op == "contains all":
            return all(y in s for y in vals)
        if op == "excludes":
            return x not in s
        if op == "excludes any":
            return any(y not in s for y in vals)
        if op == "excludes all":
            return all(y not in s for y in vals)
        if op == "begin with":
            return s.startswith(x)
        if op == "not begin with":
            return not s.startswith(x)
        if op == "end with":
            return s.endswith(x)
        if op == "not end with":
            return not s.endswith(x)
        if op == "less than":
            return s < x
        if op == "more than":
            return s > x
        if op == "image":
            return s == x or ("\\" not in x and s.endswith("\\" + x))
        raise ValueError(op)


@dataclass
class Element:
    """One rule of a filter: a single condition, or a ``<Rule>`` combining several."""
    eid: str                          # stable identifier, e.g. "ProcessCreate/exclude#17"
    relation: str                     # and | or (for a single condition: or)
    conditions: list[Condition]
    name: str | None = None
    compound: bool = False

    def matches(self, ev: dict) -> bool:
        if not self.conditions:
            return False
        if self.relation == "and":
            return all(c.test(ev.get(c.field)) for c in self.conditions)
        return any(c.test(ev.get(c.field)) for c in self.conditions)

    def text(self) -> str:
        inner = f" {self.relation.upper()} ".join(c.text() for c in self.conditions)
        return f"({inner})" if self.compound else inner

    @property
    def fields(self) -> set[str]:
        return {c.field for c in self.conditions}


@dataclass
class Filter:
    tag: str
    onmatch: str                      # include | exclude
    relation: str                     # how its elements combine: or | and | fields (OR per field, AND across)
    elements: list[Element] = field(default_factory=list)
    _fast: object = None

    def matches(self, ev: dict) -> bool:
        if not self.elements:
            return False
        if self.relation == "and":
            return all(e.matches(ev) for e in self.elements)
        if self.relation == "fields":
            return all(any(e.matches(ev) for e in group) for group in self.field_groups())
        if self._fast is None:
            self._fast = _FastOr(self.elements)
        return self._fast(ev)

    def field_groups(self) -> list[list[Element]]:
        """Elements grouped by field (a compound rule is a group of its own), for relation "fields"."""
        groups: dict[str, list[Element]] = {}
        for e in self.elements:
            key = e.eid if e.compound or len(e.conditions) != 1 else e.conditions[0].field
            groups.setdefault(key, []).append(e)
        return list(groups.values())

    def matching_elements(self, ev: dict) -> list[Element]:
        return [e for e in self.elements if e.matches(ev)]


class _FastOr:
    """OR of elements, with single conditions merged by field and operator (sets, tuples, one regex)."""

    def __init__(self, elements: list[Element]):
        groups: dict[tuple[str, str], list[str]] = {}
        self.others: list[Element] = []
        # compound AND rules with an "is" / "image" condition: looked up by that condition's value
        self.keyed: dict[tuple[str, str], dict[str, list[Element]]] = {}
        for e in elements:
            if not e.compound and len(e.conditions) == 1 and e.conditions[0].op in (
                    "is", "image", "contains", "begin with", "end with"):
                c = e.conditions[0]
                groups.setdefault((c.field, c.op), []).append(c.values[0])
                continue
            key = None
            if e.relation == "and" and e.conditions:
                key = next((c for c in e.conditions if c.op == "is"), None) or next(
                    (c for c in e.conditions if c.op == "image"), None)
            if key is None:
                self.others.append(e)
            else:
                v = key.values[0]
                kind = "image" if key.op == "image" and "\\" not in v else "is"
                self.keyed.setdefault((key.field, kind), {}).setdefault(v, []).append(e)
        self.tests = []
        for (fld, op), vals in sorted(groups.items()):
            if op == "is":
                self.tests.append((fld, "set", frozenset(vals)))
            elif op == "image":
                names = frozenset(v for v in vals if "\\" not in v)
                self.tests.append((fld, "image", (frozenset(vals), tuple("\\" + v for v in names))))
            elif op == "contains":
                self.tests.append((fld, "re", re.compile("|".join(re.escape(v) for v in sorted(set(vals))))))
            elif op == "begin with":
                self.tests.append((fld, "pre", tuple(sorted(set(vals)))))
            else:
                self.tests.append((fld, "suf", tuple(sorted(set(vals)))))

    def __call__(self, ev: dict) -> bool:
        for fld, kind, arg in self.tests:
            s = (ev.get(fld) or "").lower()
            if kind == "set":
                if s in arg:
                    return True
            elif kind == "pre":
                if s.startswith(arg):
                    return True
            elif kind == "suf":
                if s.endswith(arg):
                    return True
            elif kind == "re":
                if arg.search(s):
                    return True
            elif s in arg[0] or (arg[1] and s.endswith(arg[1])):
                return True
        for (fld, kind), table in self.keyed.items():
            s = (ev.get(fld) or "").lower()
            cands = table.get(s, ())
            if kind == "image" and "\\" in s:
                cands = list(cands) + table.get(s.rsplit("\\", 1)[1], [])
            for e in cands:
                if e.matches(ev):
                    return True
        return any(e.matches(ev) for e in self.others)


@dataclass
class SysmonConfig:
    name: str
    schema: str
    filters: dict[str, list[Filter]]
    warnings: list[str] = field(default_factory=list)

    def mentioned(self, tag: str) -> bool:
        return tag in self.filters

    def includes(self, tag: str) -> list[Filter]:
        return [f for f in self.filters.get(tag, ()) if f.onmatch == "include"]

    def excludes(self, tag: str) -> list[Filter]:
        return [f for f in self.filters.get(tag, ()) if f.onmatch == "exclude"]

    def logged(self, ev: dict) -> bool:
        eid = ev.get("EventID")
        if eid in UNFILTERED:
            return True
        tag = ID_TAG.get(eid)
        if tag is None:
            return True
        filters = self.filters.get(tag)
        if not filters:
            return False                                   # not configured
        has_include = False
        for f in filters:
            if f.onmatch == "exclude":
                if f.matches(ev):
                    return False
            else:
                has_include = True
        if not has_include:
            return True
        return any(f.matches(ev) for f in filters if f.onmatch == "include")

    def explain(self, ev: dict) -> tuple[bool, list[str]]:
        """Whether the event is logged, and the element ids that decided it."""
        eid = ev.get("EventID")
        tag = ID_TAG.get(eid)
        if eid in UNFILTERED or tag is None:
            return True, []
        if tag not in self.filters:
            return False, [f"{tag}:not-configured"]
        hits = [e.eid for f in self.excludes(tag) for e in f.matching_elements(ev)]
        if hits:
            return False, hits
        inc = self.includes(tag)
        if not inc:
            return True, []
        hits = [e.eid for f in inc for e in f.matching_elements(ev)]
        return (bool(hits), hits or [f"{tag}:no-include-matched"])

    def elements(self):
        for tag, fs in self.filters.items():
            for f in fs:
                yield from ((tag, f, e) for e in f.elements)

    def size(self) -> int:
        return sum(len(f.elements) for fs in self.filters.values() for f in fs)


def _condition(el: ET.Element) -> Condition:
    op = (el.get("condition") or "is").strip().lower()
    if op not in OPS:
        raise ValueError(f"unknown condition {op!r}")
    raw = (el.text or "").strip()
    vals = tuple(v.strip().lower() for v in raw.split(";")) if op in LIST_OPS else (raw.lower(),)
    if op in LIST_OPS:
        vals = tuple(v for v in vals if v) or ("",)
    return Condition(el.tag, op, vals, raw)


def read_tree(path: str | Path) -> ET.ElementTree:
    """The configuration's XML, comments kept (licence and attribution headers survive a patch)."""
    return ET.parse(path, parser=ET.XMLParser(target=ET.TreeBuilder(insert_comments=True)))


def element_nodes(root: ET.Element) -> dict[str, tuple[ET.Element, ET.Element, str]]:
    """Element id -> (event filter node, rule node, filter relation), numbered exactly as ``parse`` numbers them."""
    out: dict[str, tuple[ET.Element, ET.Element, str]] = {}
    counters: dict[tuple[str, str], int] = {}
    for evf, rel in _filters(root):
        key = (evf.tag, (evf.get("onmatch") or "exclude").strip().lower())
        for el in evf:
            if isinstance(el.tag, str):
                counters[key] = counters.get(key, 0) + 1
                out[f"{key[0]}/{key[1]}#{counters[key]}"] = (evf, el, rel)
    return out


def _filters(root: ET.Element):
    schema = root.get("schemaversion", "")
    try:
        schema_num = float(schema)
    except ValueError:
        schema_num = 99.0
    default_rel = "or" if schema_num <= 4.1 else "fields"
    ef = root.find("EventFiltering")
    if ef is None:
        return
    for child in ef:
        if not isinstance(child.tag, str):
            continue
        if child.tag == "RuleGroup":
            rel = (child.get("groupRelation") or "and").strip().lower()       # documented default: AND
            for c in child:
                if isinstance(c.tag, str) and c.tag in TAG_IDS:
                    yield c, rel
        elif child.tag in TAG_IDS:
            yield child, default_rel


def parse(path: str | Path, name: str | None = None) -> SysmonConfig:
    return parse_root(ET.parse(path).getroot(), name or Path(path).stem)


def parse_root(root: ET.Element, name: str) -> SysmonConfig:
    schema = root.get("schemaversion", "")
    try:
        schema_num = float(schema)
    except ValueError:
        schema_num = 99.0
    default_rel = "or" if schema_num <= 4.1 else "fields"
    ef = root.find("EventFiltering")
    filters: dict[str, list[Filter]] = {}
    warnings: list[str] = []
    counters: dict[tuple[str, str], int] = {}
    if ef is None:
        return SysmonConfig(name, schema, filters, ["no EventFiltering"])
    for child in ef:
        if not isinstance(child.tag, str):
            continue
        if child.tag == "RuleGroup":
            rel = (child.get("groupRelation") or "and").strip().lower()       # documented default: AND
            members = [(c, rel) for c in child if isinstance(c.tag, str)]
        else:
            members = [(child, default_rel)]
        for evf, rel in members:
            if evf.tag not in TAG_IDS:
                warnings.append(f"unknown event filter {evf.tag}")
                continue
            onmatch = (evf.get("onmatch") or "exclude").strip().lower()
            flt = Filter(evf.tag, onmatch, rel)
            for el in evf:
                if not isinstance(el.tag, str):
                    continue
                key = (evf.tag, onmatch)
                counters[key] = counters.get(key, 0) + 1
                eid = f"{evf.tag}/{onmatch}#{counters[key]}"
                if el.tag == "Rule":
                    conds = [_condition(c) for c in el if isinstance(c.tag, str)]
                    flt.elements.append(Element(eid, (el.get("groupRelation") or "and").strip().lower(), conds,
                                                el.get("name"), compound=True))
                else:
                    flt.elements.append(Element(eid, "or", [_condition(el)], el.get("name")))
            filters.setdefault(evf.tag, []).append(flt)
    return SysmonConfig(name, schema, filters, warnings)
