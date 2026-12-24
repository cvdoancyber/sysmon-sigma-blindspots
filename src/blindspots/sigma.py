"""Load SigmaHQ Windows rules with pySigma and compile them to the IR of ``blindspots.ir``.

The corpus is every rule with ``product: windows`` in the core, threat-hunting
and emerging-threats rule sets of a SigmaHQ checkout pinned in
``data/sources.lock``. The rule's logsource is turned into conditions on the
event's channel and event ID (Sysmon for the Sysmon-style categories), the same
mapping the Sysmon and Windows processing pipelines of pySigma apply.
"""

from __future__ import annotations

import re
import warnings
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import ValueListPlaceholderTransformation
from sigma.rule import SigmaRule
from sigma.types import (
    SigmaBool,
    SigmaCasedString,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaExists,
    SigmaExpansion,
    SigmaFieldReference,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
    SpecialChars,
)

from .ir import pred_fields

warnings.filterwarnings("ignore", category=UserWarning, module="sigma")

SYSMON = "Microsoft-Windows-Sysmon/Operational"
PS_OP = "Microsoft-Windows-PowerShell/Operational"
PS_CLASSIC = "Windows PowerShell"

SYSMON_CATEGORIES = {
    "process_creation": [1], "file_change": [2], "network_connection": [3], "sysmon_status": [4, 16],
    "process_termination": [5], "driver_load": [6], "image_load": [7], "create_remote_thread": [8],
    "raw_access_thread": [9], "process_access": [10], "file_event": [11], "registry_add": [12],
    "registry_delete": [12], "registry_set": [13], "registry_rename": [14], "registry_event": [12, 13, 14],
    "create_stream_hash": [15], "pipe_created": [17, 18], "wmi_event": [19, 20, 21], "dns_query": [22],
    "file_delete": [23, 26], "file_delete_detected": [26], "clipboard_capture": [24],
    "process_tampering": [25], "file_block_executable": [27], "file_block_shredding": [28],
    "file_executable_detected": [29], "sysmon_error": [255],
}
REGISTRY_EVENT_TYPE = {"registry_add": ["CreateKey"], "registry_delete": ["DeleteKey", "DeleteValue"]}
OTHER_CATEGORIES = {
    "ps_module": (PS_OP, [4103]), "ps_script": (PS_OP, [4104]),
    "ps_classic_start": (PS_CLASSIC, [400]), "ps_classic_provider_start": (PS_CLASSIC, [600]),
    "ps_classic_script": (PS_CLASSIC, [800]),
}
SERVICES = {
    "security": "Security", "system": "System", "application": "Application", "sysmon": SYSMON,
    "powershell": PS_OP, "powershell-classic": PS_CLASSIC,
    "taskscheduler": "Microsoft-Windows-TaskScheduler/Operational",
    "wmi": "Microsoft-Windows-WMI-Activity/Operational", "dns-server": "DNS Server",
    "dns-client": "Microsoft-Windows-DNS Client Events/Operational",
    "windefend": "Microsoft-Windows-Windows Defender/Operational",
    "firewall-as": "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
    "bits-client": "Microsoft-Windows-Bits-Client/Operational", "ntlm": "Microsoft-Windows-NTLM/Operational",
    "codeintegrity-operational": "Microsoft-Windows-CodeIntegrity/Operational",
    "terminalservices-localsessionmanager":
        "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "smbclient-security": "Microsoft-Windows-SmbClient/Security",
    "driver-framework": "Microsoft-Windows-DriverFrameworks-UserMode/Operational",
    "openssh": "OpenSSH/Operational", "lsa-server": "Microsoft-Windows-LSA/Operational",
    "capi2": "Microsoft-Windows-CAPI2/Operational", "msexchange-management": "MSExchange Management",
    "printservice-admin": "Microsoft-Windows-PrintService/Admin",
    "printservice-operational": "Microsoft-Windows-PrintService/Operational",
    "security-mitigations": "Microsoft-Windows-Security-Mitigations/KernelMode",
    "shell-core": "Microsoft-Windows-Shell-Core/Operational",
    "ldap_debug": "Microsoft-Windows-LDAP-Client/Debug",
    "appxdeployment-server": "Microsoft-Windows-AppXDeploymentServer/Operational",
    "vhdmp": "Microsoft-Windows-VHDMP/Operational", "dhcp": "Microsoft-Windows-DHCP-Server/Operational",
}

_TECH = re.compile(r"^t\d{4}(\.\d{3})?$")
MULTI, SINGLE = "\x00*", "\x00?"         # wildcard markers inside glob segments
LEVELS = ("informational", "low", "medium", "high", "critical")


@dataclass
class Rule:
    rule_id: str
    title: str
    level: str
    status: str
    techniques: list[str]
    source: str                  # core | hunting | emerging
    path: str
    channels: tuple[str, ...]    # event channels the logsource selects
    event_ids: tuple[int, ...]   # () = every event of those channels
    detection: tuple             # IR of the detection condition (logsource excluded)
    logsource: tuple             # IR of the extra logsource condition (e.g. EventType), or ("true",)
    fields: frozenset = field(default_factory=frozenset)
    category: str = ""           # logsource category, or the service for service-only rules

    @property
    def node(self) -> tuple:
        if self.logsource == ("true",):
            return self.detection
        return ("and", [self.logsource, self.detection])


class Unsupported(Exception):
    pass


def _string(field_name: str, s: SigmaString) -> tuple:
    cased = isinstance(s, SigmaCasedString)
    if s.contains_placeholder():
        raise Unsupported("placeholder")
    parts = list(s.s)
    lead = bool(parts) and parts[0] == SpecialChars.WILDCARD_MULTI
    trail = len(parts) > 1 and parts[-1] == SpecialChars.WILDCARD_MULTI
    core = parts[int(lead): len(parts) - int(trail)] if (lead or trail) else parts
    if all(isinstance(p, str) for p in core):
        lit = "".join(core)
        lit = lit if cased else lit.lower()
        if lead and trail:
            mode = "contains"
        elif lead:
            mode = "suffix"
        elif trail:
            mode = "prefix"
        else:
            mode = "eq"
        if lead and len(parts) == 1:              # a lone "*": anything non-null
            return ("exists", field_name, True)
        return ("str", field_name, mode, lit, cased)
    segs: list[str] = []                       # literal segments (lower-case) and the wildcards MULTI / SINGLE
    for p in parts:
        if p == SpecialChars.WILDCARD_MULTI:
            segs.append(MULTI)
        elif p == SpecialChars.WILDCARD_SINGLE:
            segs.append(SINGLE)
        elif isinstance(p, str):
            p = p if cased else p.lower()
            if segs and segs[-1] not in (MULTI, SINGLE):
                segs[-1] += p
            else:
                segs.append(p)
        else:
            raise Unsupported(f"string part {p!r}")
    return glob_leaf(field_name, tuple(segs), cased)


def glob_leaf(field_name: str, segs: tuple, cased: bool = False) -> tuple:
    """("glob", field, compiled anchored regex, segments) from wildcard segments."""
    src = "".join(".*" if s == MULTI else "." if s == SINGLE else re.escape(s) for s in segs)
    flags = re.DOTALL | (0 if cased else re.IGNORECASE)
    return ("glob", field_name, re.compile("^" + src + "$", flags), segs)


def _value(field_name, value) -> tuple:
    if isinstance(value, SigmaExpansion):
        return ("or", [_value(field_name, v) for v in value.values])
    if isinstance(value, SigmaString):
        return _string(field_name, value)
    if isinstance(value, SigmaRegularExpression):
        flags = 0
        for flag in value.flags:
            flags |= SigmaRegularExpression.sigma_to_python_flags[flag]
        try:
            return ("re", field_name, re.compile(str(value.regexp), flags))
        except re.error as e:
            raise Unsupported(f"regex: {e}") from e
    if isinstance(value, SigmaCIDRExpression):
        return ("cidr", field_name, value.network)
    if isinstance(value, SigmaCompareExpression):
        op = {SigmaCompareExpression.CompareOperators.LT: "lt",
              SigmaCompareExpression.CompareOperators.LTE: "lte",
              SigmaCompareExpression.CompareOperators.GT: "gt",
              SigmaCompareExpression.CompareOperators.GTE: "gte"}[value.op]
        return ("cmp", field_name, op, int(value.number.number))
    if isinstance(value, SigmaNumber):
        return ("num", field_name, int(value.number))
    if isinstance(value, SigmaBool):
        return ("str", field_name, "eq", str(value.boolean).lower(), False)
    if isinstance(value, SigmaNull):
        return ("null", field_name)
    if isinstance(value, SigmaExists):
        return ("exists", field_name, bool(value.exists))
    if isinstance(value, SigmaFieldReference):
        return ("fieldref", field_name, value.field)
    raise Unsupported(f"value type {type(value).__name__}")


def compile_condition(node) -> tuple:
    if isinstance(node, ConditionAND):
        return ("and", [compile_condition(a) for a in node.args])
    if isinstance(node, ConditionOR):
        return ("or", [compile_condition(a) for a in node.args])
    if isinstance(node, ConditionNOT):
        return ("not", compile_condition(node.args[0]))
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return _value(node.field, node.value)
    if isinstance(node, ConditionValueExpression):
        inner = _value("*", node.value)
        if inner[0] == "or":
            return ("or", [("kw", x) for x in inner[1]])
        return ("kw", inner)
    raise Unsupported(f"condition node {type(node).__name__}")


def logsource_selector(ls) -> tuple[tuple[str, ...], tuple[int, ...], tuple]:
    """(channels, event ids, extra IR condition) for a Windows logsource, or Unsupported."""
    cat, svc = ls.category, ls.service
    if cat in SYSMON_CATEGORIES and svc in (None, "sysmon"):
        extra = ("true",)
        if cat in REGISTRY_EVENT_TYPE:
            extra = ("or", [("str", "EventType", "eq", t.lower(), False) for t in REGISTRY_EVENT_TYPE[cat]])
        return (SYSMON,), tuple(SYSMON_CATEGORIES[cat]), extra
    if cat in OTHER_CATEGORIES and svc is None:
        ch, ids = OTHER_CATEGORIES[cat]
        return (ch,), tuple(ids), ("true",)
    if cat is None and svc in SERVICES:
        return (SERVICES[svc],), (), ("true",)
    raise Unsupported(f"logsource {cat}/{svc}")


def corpus_files(root: str | Path) -> list[tuple[str, Path]]:
    root = Path(root)
    out = [("core", f) for f in sorted((root / "rules" / "windows").rglob("*.yml"))]
    out += [("hunting", f) for f in sorted((root / "rules-threat-hunting" / "windows").rglob("*.yml"))]
    for f in sorted((root / "rules-emerging-threats").rglob("*.yml")):
        if re.search(r"^\s*product:\s*windows\s*$", f.read_text(encoding="utf-8"), re.M):
            out.append(("emerging", f))
    return out


def placeholder_files(root: str | Path) -> list[tuple[str, Path]]:
    """SigmaHQ's placeholder rules for Windows: rules that need site-specific lists (DCs, admins…)."""
    return [("site", f) for f in sorted((Path(root) / "rules-placeholder" / "windows").rglob("*.yml"))]


def load_rules(root: str | Path, site_vars: dict | None = None,
               files: list | None = None) -> tuple[list[Rule], Counter]:
    """Parse and compile the Windows corpus. Returns (rules, counter of skipped files by reason).

    With ``site_vars``, the placeholder rules are loaded instead, their ``%name%`` lists filled from it.
    """
    root = Path(root)
    rules: list[Rule] = []
    skipped: Counter = Counter()
    seen: set[str] = set()
    pipeline = None
    if site_vars is not None:
        files = files if files is not None else placeholder_files(root)
        pipeline = ProcessingPipeline(items=[ProcessingItem(ValueListPlaceholderTransformation())],
                                      vars={k: v for k, v in site_vars.items() if v})
    for source, f in (files if files is not None else corpus_files(root)):
        rel = f.relative_to(root).as_posix()
        try:
            r = SigmaRule.from_yaml(f.read_text(encoding="utf-8"))
            if pipeline is not None:
                pipeline.apply(r)
            if r.logsource.product != "windows":
                skipped["other_product"] += 1
                continue
            channels, ids, extra = logsource_selector(r.logsource)
            conds = [compile_condition(pc.parsed) for pc in r.detection.parsed_condition]
        except Unsupported as e:
            skipped[str(e).split(":")[0].split(" ")[0]] += 1
            continue
        except Exception:                               # malformed rule or pySigma limitation
            skipped["parse_error"] += 1
            continue
        if getattr(r.detection, "aggregation", None) or "|" in str(r.detection.condition):
            skipped["aggregation"] += 1
            continue
        rid = str(r.id or f.stem)
        if rid in seen:
            skipped["duplicate"] += 1
            continue
        seen.add(rid)
        detection = conds[0] if len(conds) == 1 else ("or", conds)
        techniques = sorted({t.name.upper() for t in (r.tags or [])
                             if t.namespace == "attack" and _TECH.match(t.name.lower())})
        rule = Rule(rule_id=rid, title=r.title, level=str(r.level or "medium").split(".")[-1].lower(),
                    status=str(r.status or "experimental").split(".")[-1].lower(), techniques=techniques,
                    source=source, path=rel, channels=channels, event_ids=ids, detection=detection,
                    logsource=extra, category=str(r.logsource.category or r.logsource.service or ""))
        rule.fields = frozenset(pred_fields(rule.node))
        rules.append(rule)
    return rules, skipped
