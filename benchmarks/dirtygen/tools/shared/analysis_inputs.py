"""Read selected parsed results. File integrity and execution are separate stages."""

import json
import csv
import statistics
from typing import Any
from pathlib import Path


def load_sources(specifications, root, *, protocol=None):
    sources = {}
    for spec in specifications:
        name = spec["id"]
        if name in sources:
            raise ValueError(f"duplicate source: {name}")
        document = json.loads((root / spec["report"]).read_text())
        if protocol is not None and document.get("protocol") != protocol:
            raise ValueError(f"{name}: report protocol differs from plan")
        rows = document
        for field in spec["samples_path"]:
            rows = rows[field]
        measured = {}
        for row in rows:
            if any(row[field] != value for field, value in spec.get("select", {}).items()):
                continue
            if row["warmup"]:
                continue
            repetition = row["repetition"]
            if repetition in measured:
                raise ValueError(f"duplicate repetition: {name}/{repetition}")
            for field, expected in spec.get("expected", {}).items():
                if row[field] != expected:
                    raise ValueError(f"{name}/{repetition}: {field} differs")
            measured[repetition] = row
        if set(measured) != set(spec["repetitions"]):
            raise ValueError(f"missing or unexpected repetitions: {name}")
        sources[name] = measured
    return sources


def paired_repetitions(*sources):
    if not sources or not sources[0] or any(set(s) != set(sources[0]) for s in sources):
        raise ValueError("pair has missing or different repetitions")
    return sorted(sources[0])


def write_json(path, document):
    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")


def write_csv(path, rows):
    with path.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows({key: json.dumps(value, sort_keys=True)
                          if isinstance(value, (dict, list)) else value
                          for key, value in row.items()} for row in rows)


def summarize(values: list[int | float | None]) -> dict[str, Any]:
    present = [value for value in values if value is not None]
    if not present:
        return {"count": len(values), "non_null_count": 0, "min": None,
                "median": None, "mean": None, "max": None, "mad": None,
                "q1_inclusive": None, "q3_inclusive": None,
                "iqr_inclusive": None}
    median = statistics.median(present)
    if len(present) == 1:
        q1 = q3 = present[0]
    else:
        q1, _, q3 = statistics.quantiles(
            present, n=4, method="inclusive")
    return {"count": len(values), "non_null_count": len(present),
            "min": min(present), "median": median, "mean": statistics.mean(present), "max": max(present),
            "mad": statistics.median(abs(value - median)
                                     for value in present),
            "q1_inclusive": q1, "q3_inclusive": q3,
            "iqr_inclusive": q3 - q1}
