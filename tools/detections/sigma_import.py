#!/usr/bin/env python3
"""Import Sigma rules into SENTINEL's platform rule content (backend/detections/content/sigma_rules.json).

Reads Sigma YAML files (safe_load only), converts the supported subset (see backend/detections/sigma.py), validates
each result with the same validator as the built-in rules, keeps rules of the chosen status and level, and prints a
report of what was refused and why. A rule is imported completely or not at all.

  backend/.venv/bin/python tools/detections/sigma_import.py --input ~/sigma/rules/windows/process_creation \\
      --input ~/sigma/rules/linux/process_creation --root ~/sigma --status stable,test --level high,critical
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

OUTPUT = Path(__file__).resolve().parents[2] / "backend" / "detections" / "content" / "sigma_rules.json"


def import_rules(paths, root=None, statuses=("stable", "test"), levels=("high", "critical")):
    import yaml

    from backend.detections.rules import DetectionRule, _validate_rule
    from backend.detections.sigma import Unsupported, convert
    rules, refused, seen = [], Counter(), set()
    files = sorted({f for p in paths for f in (Path(p).rglob("*.yml") if Path(p).is_dir() else [Path(p)])})
    for file in files:
        try:
            document = yaml.safe_load(file.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, yaml.YAMLError):
            refused["unreadable YAML"] += 1
            continue
        if not isinstance(document, dict):
            refused["not a rule"] += 1
            continue
        if str(document.get("status") or "") not in statuses:
            refused[f"status {document.get('status')}"] += 1
            continue
        if str(document.get("level") or "") not in levels:
            refused[f"level {document.get('level')}"] += 1
            continue
        relative = str(file.relative_to(root)) if root and file.is_relative_to(root) else ""
        try:
            data = convert(document, relative)
            rule = DetectionRule(enabled=True, **{**data, "mitre": tuple(data["mitre"])})
            _validate_rule(rule)
        except Unsupported as exc:
            refused[str(exc).split(" (")[0][:70]] += 1
            continue
        except ValueError as exc:
            refused["SENTINEL validation: " + str(exc).split(": ", 1)[-1][:50]] += 1
            continue
        if data["rule_id"] in seen:
            refused["duplicate id"] += 1
            continue
        seen.add(data["rule_id"])
        rules.append(data)
    return sorted(rules, key=lambda r: r["rule_id"]), refused, len(files)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--input", action="append", required=True, help="Sigma rule file or folder (repeatable)")
    p.add_argument("--root", help="Sigma repository root, for source links")
    p.add_argument("--status", default="stable,test")
    p.add_argument("--level", default="high,critical")
    p.add_argument("--output", default=str(OUTPUT))
    p.add_argument("--dry-run", action="store_true", help="report only, write nothing")
    args = p.parse_args(argv)
    rules, refused, total = import_rules(args.input, Path(args.root).resolve() if args.root else None,
                                         tuple(args.status.split(",")), tuple(args.level.split(",")))
    print(f"read {total} Sigma files: imported {len(rules)}, not imported {sum(refused.values())}")
    for reason, count in refused.most_common(25):
        print(f"  {count:5}  {reason}")
    if args.dry_run:
        print("DRY RUN: nothing written")
        return
    Path(args.output).write_text(json.dumps({"format": "sentinel-sigma-content/1", "rules": rules}, indent=1,
                                            ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {args.output}")


if __name__ == "__main__":
    main()
