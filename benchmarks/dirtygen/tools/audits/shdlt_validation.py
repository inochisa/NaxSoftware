"""Audit explicitly selected physical logger lifecycles, not experiment history."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from typing import Any
from tools.shared.input_files import read


class AuditError(ValueError):
    pass


def parse_trace_lifecycle(path: Path) -> dict[str, Any]:
    lifecycles: dict[tuple[int, int, int], list[str]] = {}
    architectural = 0
    malformed = 0
    with path.open("r", encoding="utf-8", errors="replace") as stream:
        for line in stream:
            if line.startswith("rv mmu store "):
                architectural += 1
            elif line.startswith("rv mmu physical-store "):
                fields = line.split()
                if len(fields) != 12:
                    malformed += 1
                    continue
                try:
                    key = (int(fields[3]), int(fields[4]), int(fields[5]))
                    int(fields[10])
                except ValueError:
                    malformed += 1
                    continue
                state = fields[11]
                if state not in ("pending", "committed", "superseded", "error"):
                    malformed += 1
                    continue
                lifecycles.setdefault(key, []).append(state)
    committed = sum(states == ["pending", "committed"] for states in lifecycles.values())
    superseded = sum(states == ["pending", "superseded"] for states in lifecycles.values())
    errors = sum(states == ["error"] for states in lifecycles.values())
    bad = [list(key) + states for key, states in lifecycles.items() if states not in (["pending", "committed"], ["pending", "superseded"], ["error"])]
    return {
        "attempts": len(lifecycles),
        "committed": committed,
        "superseded": superseded,
        "error": errors,
        "bad_lifecycles": bad,
        "malformed": malformed,
        "architectural_mmu_stores": architectural,
    }


def audit_traces(root: Path, cases: list[dict]) -> list[dict]:
    results = []
    for case in cases:
        trace = parse_trace_lifecycle(root / case["trace"])
        if trace["bad_lifecycles"] or trace["malformed"]:
            raise AuditError(f"{case['trace']}: malformed or incomplete physical lifecycle")
        for field, expected in case.get("expected", {}).items():
            if trace[field] != expected:
                raise AuditError(f"{case['trace']}: {field} differs from selected expectation")
        results.append({"trace": case["trace"], **trace})
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.output.exists():
            raise FileExistsError(args.output)
        rows = audit_traces(args.root, read(args.inputs)["traces"])
        with args.output.open("x") as stream:
            json.dump({"scope": "PHYSICAL_LIFECYCLE_ONLY", "status": "PASS",
                       "traces": rows}, stream, indent=2)
            stream.write("\n")
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"lifecycle audit: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
