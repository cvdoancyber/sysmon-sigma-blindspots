"""The study: static analysis of five public Sysmon configurations against SigmaHQ, configuration
repair, and replay of the OTRF Security-Datasets Sysmon events.

Phases (each deterministic; results do not depend on scheduling):

1. **static**: every Sysmon-channel Sigma rule is classified under every configuration (covered,
   partial, dead, unknown). Rules are analysed in fixed chunks, each in a freshly forked worker,
   so Z3 sees the same sequence of queries whatever the number of workers.
2. **repair**: for each configuration, the dead rules (all of them, then only high and critical
   ones) are revived by include and narrowing edits (``patch.py``), re-checked by the analyzer.
3. **replay**: every Sysmon event of the datasets is matched against every rule (reference
   alerts, as if everything were logged) and filtered through each configuration and patched
   configuration; the static verdicts are then compared with what the replay keeps.
"""

from __future__ import annotations

import json
import multiprocessing as mp
import platform
import time
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from importlib.metadata import version
from pathlib import Path

from .events import dataset_files, iter_records, normalise
from .ir import evaluate, lower_view
from .patch import repair
from .sigma import LEVELS, SYSMON, load_rules
from .smt import Analyzer, rule_event_ids
from .sysmon import ID_TAG, SCHEMA, UNFILTERED, parse_root, read_tree

CHUNK = 100
VARIANTS = {"all": LEVELS, "high": ("high", "critical")}
# Sysmon event IDs whose EventType the ID fixes. Some NXLog records of the datasets lost Sysmon's
# EventType (NXLog wrote its own, which the pipeline renamed EventTypeOrignal); it is restored here.
# Event ID 12 (CreateKey / DeleteKey / DeleteValue) cannot be restored: such records are left out of the
# replay (counted), since a filter or rule on EventType would misjudge them.
FIXED_EVENT_TYPE = {13: "SetValue", 14: "RenameKey", 17: "CreatePipe", 18: "ConnectPipe"}
TYPED_IDS = (12, 13, 14, 17, 18, 19, 20, 21)
_S: dict = {}                                   # state shared with forked workers


def sysmon_rules(sigma_root) -> tuple[list, Counter]:
    rules, skipped = load_rules(sigma_root)
    rules = [r for r in rules if r.channels == (SYSMON,)]
    rules.sort(key=lambda r: r.path)
    return rules, skipped


def load_configs(lock: dict, config_dir) -> dict[str, ET.ElementTree]:
    return {c["name"]: read_tree(Path(config_dir) / f"{c['name']}.xml") for c in lock["configs"]}


def _pool(workers: int, per_task: bool):
    return mp.get_context("fork").Pool(workers, maxtasksperchild=1 if per_task else None)


# ------------------------------------------------------------------------------------------ static
def _static_task(args):
    name, lo, hi = args
    cfg = parse_root(_S["trees"][name].getroot(), name)
    an = Analyzer(cfg)
    return name, lo, [an.check(r) for r in _S["rules"][lo:hi]]


def static_phase(rules, trees, workers: int, log=print) -> dict[str, list]:
    _S.update(rules=rules, trees=trees)
    tasks = [(n, lo, min(lo + CHUNK, len(rules))) for n in trees for lo in range(0, len(rules), CHUNK)]
    out = {n: [None] * len(rules) for n in trees}
    t0 = time.time()
    with _pool(workers, per_task=True) as pool:
        for k, (name, lo, verdicts) in enumerate(pool.imap_unordered(_static_task, tasks), 1):
            out[name][lo:lo + len(verdicts)] = verdicts
            if k % 10 == 0 or k == len(tasks):
                log(f"  static {k}/{len(tasks)} chunks, {time.time() - t0:.0f}s")
    return out


# ------------------------------------------------------------------------------------------ repair
def _check(cfg, rules):
    an = Analyzer(cfg)
    return {r.rule_id: an.check(r) for r in rules}


def _repair_task(args):
    name, variant, ids = args
    by_id = {r.rule_id: r for r in _S["rules"]}
    return name, variant, repair(_S["trees"][name], name, [by_id[i] for i in ids], _check)


def repair_phase(rules, trees, static, workers: int, log=print) -> dict[tuple[str, str], object]:
    _S.update(rules=rules, trees=trees)
    tasks = []
    for name in trees:
        for variant, levels in VARIANTS.items():
            ids = [r.rule_id for r, v in zip(rules, static[name], strict=True)
                   if v.status == "dead" and r.level in levels]
            tasks.append((name, variant, ids))
    out = {}
    with _pool(workers, per_task=True) as pool:
        for name, variant, rep in pool.imap_unordered(_repair_task, tasks):
            out[(name, variant)] = rep
            log(f"  repair {name}/{variant}: dead {rep.before} -> {rep.after} in {rep.rounds} round(s)")
    return out


# ------------------------------------------------------------------------------------------ replay
def _replay_task(path):
    rules, configs, index = _S["rules"], _S["configs"], _S["index"]
    nodes = [r.node for r in rules]
    names = [n for n, _ in configs]
    P = {"events": Counter(), "kept": {n: Counter() for n in names}, "ref": Counter(),
         "alerts_kept": {n: Counter() for n in names}, "fields": defaultdict(set), "other_channel": 0,
         "alert_events": 0, "monotone_violations": Counter(), "event_type_restored": Counter(),
         "event_type_missing": Counter()}
    pairs = [(i, j) for i, (n, _) in enumerate(configs) for j, (m, _) in enumerate(configs) if m.startswith(n + "+")]
    for rec in iter_records(path):
        ev = normalise(rec)
        if ev.get("Channel") != SYSMON:
            P["other_channel"] += 1
            continue
        eid = ev.get("EventID")
        if eid in TYPED_IDS and not ev.get("EventType"):
            if eid in FIXED_EVENT_TYPE:
                ev["EventType"] = FIXED_EVENT_TYPE[eid]
                P["event_type_restored"][eid] += 1
            else:
                P["event_type_missing"][eid] += 1
                continue
        P["events"][eid] += 1
        P["fields"][eid].update(ev)
        logged = [cfg.logged(ev) for _, cfg in configs]
        for k, n in enumerate(names):
            if logged[k]:
                P["kept"][n][eid] += 1
        for i, j in pairs:
            if logged[i] and not logged[j]:
                P["monotone_violations"][names[j]] += 1
        cand = index.get(eid)
        if not cand:
            continue
        low = lower_view(ev)
        fired = [i for i in cand if evaluate(nodes[i], ev, low)]
        if fired:
            P["alert_events"] += 1
        for i in fired:
            P["ref"][i] += 1
            for k, n in enumerate(names):
                if logged[k]:
                    P["alerts_kept"][n][i] += 1
    P["fields"] = {k: sorted(v) for k, v in P["fields"].items()}
    return P


def replay_phase(rules, configs: list[tuple[str, object]], files, workers: int, log=print) -> dict:
    index: dict[int, list[int]] = defaultdict(list)
    for i, r in enumerate(rules):
        for e in rule_event_ids(r):
            index[e].append(i)
    _S.update(rules=rules, configs=configs, index=dict(index))
    names = [n for n, _ in configs]
    T = {"events": Counter(), "kept": {n: Counter() for n in names}, "ref": Counter(),
         "alerts_kept": {n: Counter() for n in names}, "fields": defaultdict(set), "other_channel": 0,
         "alert_events": 0, "monotone_violations": Counter(), "files": 0, "event_type_restored": Counter(),
         "event_type_missing": Counter()}
    t0 = time.time()
    with _pool(workers, per_task=False) as pool:
        for k, P in enumerate(pool.imap_unordered(_replay_task, files, chunksize=4), 1):
            T["files"] += 1
            for key in ("events", "ref", "monotone_violations", "event_type_restored", "event_type_missing"):
                T[key].update(P[key])
            for key in ("kept", "alerts_kept"):
                for n in names:
                    T[key][n].update(P[key][n])
            for e, fs in P["fields"].items():
                T["fields"][e].update(fs)
            T["other_channel"] += P["other_channel"]
            T["alert_events"] += P["alert_events"]
            if k % 100 == 0 or k == len(files):
                log(f"  replay {k}/{len(files)} files, {time.time() - t0:.0f}s")
    return T


# ------------------------------------------------------------------------------------------ results
def _flags(v) -> str:
    if v.status == "dead":
        return "dead:" + "+".join(v.causes)
    if v.status == "partial":
        f = [x for x, on in (("gap", v.gap), ("exposed", v.exposed),
                             ("eid", any(s in ("dead", "not-configured", "disabled") for s in v.eids.values())))
             if on]
        return "partial:" + ("+".join(f) or "none")
    return v.status


def summarise_static(rules, trees, static) -> dict:
    out = {}
    for name, verdicts in static.items():
        cfg = parse_root(trees[name].getroot(), name)
        status = Counter(v.status for v in verdicts)
        causes, cats, levels = Counter(), defaultdict(Counter), defaultdict(Counter)
        partial = Counter()
        core = defaultdict(list)
        texts = {e.eid: e.text() for _, _, e in cfg.elements()}
        for r, v in zip(rules, verdicts, strict=True):
            cats[r.category][v.status] += 1
            levels[r.level][v.status] += 1
            if v.status == "dead":
                causes.update(v.causes)
                for el in v.elements:
                    core[el].append(r.rule_id)
            elif v.status == "partial":
                partial[_flags(v).split(":")[1]] += 1
        mentioned = {t: ("not-configured" if not cfg.mentioned(t) else
                         "disabled" if cfg.includes(t) and all(not f.elements for f in cfg.includes(t)) else
                         "include" if cfg.includes(t) else "exclude-only") for t in SCHEMA}
        out[name] = {
            "elements": cfg.size(), "schema": cfg.schema, "event_types": mentioned,
            "status": dict(sorted(status.items())), "partial_flags": dict(sorted(partial.items())),
            "dead_causes": dict(sorted(causes.items())),
            "by_category": {c: dict(sorted(x.items())) for c, x in sorted(cats.items())},
            "by_level": {lv: dict(sorted(levels[lv].items())) for lv in LEVELS if lv in levels},
            "inexact_rules": sum(1 for v in verdicts if v.inexact),
            "blocking_exclusions": [{"element": el, "text": texts.get(el, ""), "rules": len(ids)}
                                    for el, ids in sorted(core.items(), key=lambda x: (-len(x[1]), x[0]))],
        }
    return out


def write_verdicts_csv(path, rules, static) -> None:
    import csv
    names = list(static)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["rule_id", "path", "category", "level", "event_ids"] + names)
        for k, r in enumerate(rules):
            w.writerow([r.rule_id, r.path, r.category, r.level, " ".join(map(str, rule_event_ids(r)))]
                       + [_flags(static[n][k]) for n in names])


def _pct(a: int, b: int) -> float:
    return round(100 * a / b, 2) if b else 0.0


def summarise_replay(rules, T, static, base_names: list[str], repairs) -> tuple[dict, list]:
    total = sum(T["events"].values())
    ref_rules = {i for i, n in T["ref"].items() if n}
    ref_alerts = sum(T["ref"].values())
    out = {"files": T["files"], "events": total, "other_channel_events": T["other_channel"],
           "by_event_id": {str(k): v for k, v in sorted(T["events"].items())},
           "reference": {"alerts": ref_alerts, "alert_events": T["alert_events"], "rules_firing": len(ref_rules)},
           "configs": {}}
    unknown_fields = {}
    for e, fs in sorted(T["fields"].items()):
        tag = ID_TAG.get(e)
        if tag:
            extra = sorted(set(fs) - SCHEMA[tag] - TRANSPORT_FIELDS)
            if extra:
                unknown_fields[str(e)] = extra
    out["fields_outside_schema"] = unknown_fields
    out["event_type_restored"] = {str(k): v for k, v in sorted(T["event_type_restored"].items())}
    out["excluded_event_type_unknown"] = {str(k): v for k, v in sorted(T["event_type_missing"].items())}
    per_rule = []
    for name in T["kept"]:
        base = name.split("+")[0]
        kept_events = sum(T["kept"][name].values())
        ak = T["alerts_kept"][name]
        firing = {i for i in ref_rules if ak.get(i)}
        rec = {"events_kept": kept_events, "events_kept_pct": _pct(kept_events, total),
               "by_event_id": {str(k): v for k, v in sorted(T["kept"][name].items())},
               "alerts_kept": sum(ak.values()), "alerts_kept_pct": _pct(sum(ak.values()), ref_alerts),
               "rules_firing": len(firing), "rules_firing_pct": _pct(len(firing), len(ref_rules))}
        if name in base_names:
            verdicts = static[name]
            dead_alerting = [rules[i].rule_id for i in ref_rules if verdicts[i].status == "dead" and ak.get(i)]
            covered_lossy = [rules[i].rule_id for i in ref_rules
                             if verdicts[i].status == "covered" and ak.get(i, 0) < T["ref"][i]]
            by_status = defaultdict(lambda: [0, 0, 0])            # rules, reference alerts, kept alerts
            for i in ref_rules:
                s = verdicts[i].status
                by_status[s][0] += 1
                by_status[s][1] += T["ref"][i]
                by_status[s][2] += ak.get(i, 0)
            rec["by_static_status"] = {s: {"rules": a, "alerts": b, "kept": c}
                                       for s, (a, b, c) in sorted(by_status.items())}
            rec["validation"] = {"dead_rules_with_kept_alerts": sorted(dead_alerting),
                                 "covered_rules_losing_alerts": sorted(covered_lossy)}
        else:
            variant = name.split("+")[1]
            rep = repairs[(base, variant)]
            idx = {r.rule_id: i for i, r in enumerate(rules)}
            dead = {r.rule_id for r, v in zip(rules, static[base], strict=True)
                    if v.status == "dead" and r.level in VARIANTS[variant]}
            revived = dead - set(rep.still_dead)
            rec["monotone_violations"] = T["monotone_violations"].get(name, 0)
            rec["events_added"] = kept_events - sum(T["kept"][base].values())
            rec["events_added_pct"] = _pct(rec["events_added"], sum(T["kept"][base].values()))
            rec["alerts_recovered"] = sum(ak.values()) - sum(T["alerts_kept"][base].values())
            rec["revived_rules_firing_in_reference"] = sum(1 for r in revived if T["ref"].get(idx[r]))
            rec["revived_rules_firing_after_patch"] = sum(1 for r in revived if ak.get(idx[r]))
        out["configs"][name] = rec
    for i in sorted(ref_rules, key=lambda i: rules[i].path):
        per_rule.append([rules[i].rule_id, rules[i].path, T["ref"][i]] +
                        [T["alerts_kept"][n].get(i, 0) for n in T["kept"]])
    return out, per_rule


# NXLog / Logstash fields of the dataset records that are not Sysmon event data
TRANSPORT_FIELDS = frozenset({"Channel", "EventID", "Hostname", "Computer", "Message", "Domain", "AccountName",
                              "UserID", "AccountType", "ProcessID", "EventType", "Level", "SourceName", "Task",
                              "ProviderGuid", "Version", "OpcodeValue", "Opcode", "RecordNumber", "ThreadID",
                              "Severity", "SeverityValue", "Category", "Keywords", "EventReceivedTime",
                              "SourceModuleName", "SourceModuleType", "port", "host", "tags", "@version",
                              "@timestamp", "EventTypeOrignal", "ExecutionProcessID", "EventTime", "TimeCreated"})


def _dump(path: Path, obj) -> None:
    path.write_text(json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def dump_verdicts(path, rules, static) -> None:
    """Every verdict in full (per event ID status, proof elements, inexact leaves), one JSON line per rule."""
    with open(path, "w", encoding="utf-8") as fh:
        for k, r in enumerate(rules):
            row = {"rule_id": r.rule_id, "path": r.path}
            for n, vs in static.items():
                v = vs[k]
                row[n] = {"status": v.status, "eids": {str(e): s for e, s in sorted(v.eids.items())},
                          "causes": v.causes, "gap": v.gap, "exposed": v.exposed, "elements": v.elements,
                          "cores": {str(e): c for e, c in sorted(v.cores.items())}, "inexact": v.inexact}
            fh.write(json.dumps(row, sort_keys=True) + "\n")


def run(sigma_root, data_root, config_dir, out_dir, lock_path="data/sources.lock", workers: int = 2,
        patch_dir=None, limit: int | None = None, rule_limit: int | None = None, dump=None, log=print) -> None:
    lock = json.loads(Path(lock_path).read_text())
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    rules, skipped = sysmon_rules(sigma_root)
    rules = rules[:rule_limit]
    trees = load_configs(lock, config_dir)
    log(f"{len(rules)} Sysmon rules, {len(trees)} configurations ({time.time() - t0:.0f}s)")
    static = static_phase(rules, trees, workers, log)
    log(f"static done ({time.time() - t0:.0f}s)")
    if dump:
        dump_verdicts(dump, rules, static)
    repairs = repair_phase(rules, trees, static, workers, log)
    log(f"repair done ({time.time() - t0:.0f}s)")
    configs = []
    for name, tree in trees.items():
        configs.append((name, parse_root(tree.getroot(), name)))
        for variant in VARIANTS:
            rep = repairs[(name, variant)]
            configs.append((f"{name}+{variant}", parse_root(ET.fromstring(rep.xml), f"{name}+{variant}")))
            if patch_dir:
                Path(patch_dir).mkdir(parents=True, exist_ok=True)
                (Path(patch_dir) / f"{name}.{variant}.xml").write_bytes(rep.xml)
    files = dataset_files(data_root)[:limit]
    T = replay_phase(rules, configs, files, workers, log)
    log(f"replay done ({time.time() - t0:.0f}s)")

    _dump(out / "static.json", {"rules": len(rules), "by_category": dict(sorted(Counter(r.category for r in rules)
                                                                                .items())),
                                "by_level": {lv: sum(1 for r in rules if r.level == lv) for lv in LEVELS},
                                "configs": summarise_static(rules, trees, static)})
    write_verdicts_csv(out / "verdicts.csv", rules, static)
    replay, per_rule = summarise_replay(rules, T, static, list(trees), repairs)
    _dump(out / "replay.json", replay)
    import csv
    with open(out / "per_rule_replay.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["rule_id", "path", "reference_alerts"] + [f"kept:{n}" for n in T["kept"]])
        w.writerows(per_rule)
    _dump(out / "repair.json", {f"{n}+{v}": {**rep.summary(), "edits": [e.to_json() for e in rep.edits]}
                                for (n, v), rep in sorted(repairs.items())})
    _dump(out / "meta.json", {
        "sigma": lock["sigma"]["commit"], "security_datasets": lock["security_datasets"]["commit"],
        "configs": {c["name"]: {k: c[k] for k in ("label", "repo", "commit", "path", "license")}
                    for c in lock["configs"]},
        "sysmon_rules": len(rules), "skipped_files": dict(sorted(skipped.items())),
        "unfiltered_event_ids": list(UNFILTERED), "versions": {
            "python": ".".join(platform.python_version_tuple()[:2]), "z3-solver": version("z3-solver"),
            "pySigma": version("pySigma")}})
    log(f"results written to {out} ({time.time() - t0:.0f}s)")
