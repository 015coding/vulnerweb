#!/usr/bin/env python3
"""Summarise logs/requests.jsonl: what reached the app, by attack class.

Anything in this log got past your WAF. Labels are heuristic and never block.
"""
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

path = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "logs" / "requests.jsonl")
if not path.exists():
    sys.exit(f"no log at {path}")

total = 0
by_class = defaultdict(lambda: Counter())
samples = defaultdict(list)
for line in path.read_text().splitlines():
    try:
        e = json.loads(line)
    except json.JSONDecodeError:
        continue
    total += 1
    for c in e.get("classes", []):
        by_class[c]["reached"] += 1
        if e["status"] < 400:
            by_class[c]["ok_2xx_3xx"] += 1
        if len(samples[c]) < 3:
            samples[c].append(f'{e["method"]} {e["path"][:90]} -> {e["status"]}')

print(f"requests that reached the app: {total}")
print(f'{"class":<14}{"reached":>9}{"2xx/3xx":>9}')
for c, n in sorted(by_class.items()):
    print(f'{c:<14}{n["reached"]:>9}{n["ok_2xx_3xx"]:>9}')
for c, rows in sorted(samples.items()):
    print(f"\n[{c}]")
    for r in rows:
        print("  " + r)
