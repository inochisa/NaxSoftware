#!/usr/bin/env python3
"""Summarize explicitly selected multi-hart comparisons; no historical certification."""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
from collections import Counter, defaultdict
import json

from tools.shared.report_output import analyze_output
from tools.shared.input_files import read
from tools.shared.analysis_inputs import write_json


def performance_summary(comparison):
    groups = defaultdict(list)
    seen = set()
    selections = {}
    for summary in comparison["summaries"]:
        if "selection" in summary:
            selections[summary["id"]] = summary["selection"]
            summary = {**summary, **summary["selection"]}
        key = (summary["hart_count"], summary["workload"], summary["isolation_block_id"])
        if key in seen:
            raise ValueError(f"duplicate summary: {key}")
        seen.add(key)
        groups[key[:2]].append(summary)
    physical = defaultdict(list)
    for pair in comparison["pairings"]:
        if "pair" in pair:
            pair = {**pair, **selections[pair["pair"]]}
        for backend, events in pair.get("physical_logger", {}).items():
            if events is not None:
                physical[(pair["hart_count"], pair["workload"], backend)].append(events)
    distributions = []
    for (harts, workload, backend), events in sorted(physical.items()):
        distributions.append({"hart_count": harts, "workload": workload, "backend": backend,
            "measured_samples": len(events),
            "totals": {field: sum(row[field] for row in events) if all(row[field] is not None for row in events) else None
                       for field in ("committed", "physical_attempts", "superseded")},
            "distributions": {field: [{"value": value, "count": count}
                                      for value, count in sorted(Counter(row[field] for row in events).items(), key=lambda item: (item[0] is None, item[0]))]
                              for field in ("physical_attempts", "superseded")}})
    return {"statistics": [{"hart_count": harts, "workload": workload,
                            "blocks": sorted(rows, key=lambda r: r["isolation_block_id"])}
                           for (harts, workload), rows in sorted(groups.items())],
            "physical_distributions": distributions,
            "cross_block_distributions": comparison.get("cross_block_distributions")}


def analyze(plan, root, output):
    if output.exists():
        raise FileExistsError(output)
    results = {}
    for spec in plan["comparisons"]:
        if spec["id"] in results:
            raise ValueError(f"duplicate comparison: {spec['id']}")
        results[spec["id"]] = performance_summary(read(root / spec["file"]))
    if not results:
        raise ValueError("no comparisons selected")
    output.mkdir(parents=True)
    write_json(output / "inputs.json", plan)
    write_json(output / "summary.json", results)
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--overwrite", action="store_true", help="Replace reports after successful analysis; preserve previous directory")
    args = parser.parse_args(argv)
    try:
        results = analyze_output(analyze, read(args.inputs), args.root, args.output, overwrite=args.overwrite)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"MC results failed: {error}\n")
    print(json.dumps({"comparisons": len(results)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
