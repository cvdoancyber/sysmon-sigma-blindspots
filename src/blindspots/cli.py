"""Command line: audit a Sysmon configuration against Sigma rules, run the study, build the report."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path


def _check(args) -> int:
    from .experiment import _flags, sysmon_rules
    from .patch import repair
    from .sigma import LEVELS
    from .smt import Analyzer
    from .sysmon import parse_root, read_tree

    tree = read_tree(args.config)
    cfg = parse_root(tree.getroot(), Path(args.config).stem)
    rules, _ = sysmon_rules(args.sigma)
    if args.rules:
        rules = [r for r in rules if any(r.path.startswith(p) for p in args.rules)]
    levels = LEVELS[LEVELS.index(args.min_level):]
    an = Analyzer(cfg)
    verdicts = [an.check(r) for r in rules]
    status = Counter(v.status for v in verdicts)
    print(f"{cfg.name}: {cfg.size()} filter rules, {len(rules)} Sigma rules for the Sysmon channel")
    for s in ("covered", "partial", "dead", "unknown", "rule-unsat"):
        if status.get(s):
            print(f"  {s:<10} {status[s]:>5}")
    dead = [(r, v) for r, v in zip(rules, verdicts, strict=True) if v.status == "dead" and r.level in levels]
    if dead:
        print(f"\nDead rules (level >= {args.min_level}): no event they alert on can be logged")
        for r, v in sorted(dead, key=lambda x: (-LEVELS.index(x[0].level), x[0].path)):
            why = ", ".join(v.causes) + (f" [{'; '.join(v.elements)}]" if v.elements else "")
            print(f"  {r.level:<8} {r.title}  ({r.path})\n           {why}")
    report = {"config": str(args.config), "rules": len(rules), "status": dict(status),
              "verdicts": {r.rule_id: _flags(v) for r, v in zip(rules, verdicts, strict=True)}}
    if args.patch:
        def check(c, rs):
            a = Analyzer(c)
            return {r.rule_id: a.check(r) for r in rs}
        rep = repair(tree, cfg.name, [r for r, _ in dead], check)
        Path(args.patch).write_bytes(rep.xml)
        report["repair"] = {**rep.summary(), "edits": [e.to_json() for e in rep.edits]}
        print(f"\nPatched configuration written to {args.patch}: dead {rep.before} -> {rep.after}")
        for e in rep.edits:
            body = " | ".join(" AND ".join(c.text() for c in alt) for alt in e.conditions)
            print(f"  {e.kind:<7} {e.target}: {body[:160]}")
    if args.json:
        Path(args.json).write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return 0


def _experiment(args) -> int:
    from .experiment import run
    run(args.sigma, args.data, args.configs, args.out, lock_path=args.lock, workers=args.workers,
        patch_dir=args.patches, limit=args.limit, rule_limit=args.rule_limit, dump=args.dump,
        log=lambda m: print(m, flush=True))
    return 0


def _report(args) -> int:
    from .report import figures, results_md
    if not args.no_figures:
        figures.build(args.results, args.figures)
    results_md.build(args.results, args.docs)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="blindspots", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="which Sigma rules can never fire under a Sysmon configuration")
    c.add_argument("config", help="Sysmon configuration XML")
    c.add_argument("--sigma", required=True, help="SigmaHQ checkout (rules/windows is read)")
    c.add_argument("--rules", nargs="*", help="only rules whose path starts with one of these")
    c.add_argument("--min-level", default="medium", choices=["informational", "low", "medium", "high", "critical"],
                   help="dead rules below this level are counted but not listed or patched")
    c.add_argument("--patch", help="write a patched configuration that revives the listed dead rules")
    c.add_argument("--json", help="write verdicts and the patch as JSON")
    c.set_defaults(func=_check)
    e = sub.add_parser("experiment", help="run the study")
    e.add_argument("--sigma", default=".cache/sigma")
    e.add_argument("--data", default=".cache/security-datasets")
    e.add_argument("--configs", default=".cache/configs")
    e.add_argument("--lock", default="data/sources.lock")
    e.add_argument("--out", default="results")
    e.add_argument("--patches", default=".cache/patches", help="where patched configurations are written")
    e.add_argument("--workers", type=int, default=2)
    e.add_argument("--limit", type=int, help="only the first N dataset files (smoke test)")
    e.add_argument("--rule-limit", type=int, help="only the first N rules (smoke test)")
    e.add_argument("--dump", help="also write every verdict in full (JSON lines) to this file")
    e.set_defaults(func=_experiment)
    r = sub.add_parser("report", help="figures and generated documentation from results/")
    r.add_argument("--results", default="results")
    r.add_argument("--figures", default="docs/figures")
    r.add_argument("--docs", default=".")
    r.add_argument("--no-figures", action="store_true")
    r.set_defaults(func=_report)
    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
