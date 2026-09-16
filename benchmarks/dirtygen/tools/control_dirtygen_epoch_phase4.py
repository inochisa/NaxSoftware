#!/usr/bin/env python3
"""Inspect, pause, or change the live dirty-epoch campaign launch limit."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from run_dirtygen_epoch import now
from run_dirtygen_epoch_phase4 import (CONTROL_FILENAME, SCHEMA,
                                       read_launch_control)
from run_dirtygen_perf import write_metadata


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-root", type=Path, required=True)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--pause", action="store_true",
                        help="set desired jobs to zero; active pairs keep running")
    action.add_argument("--jobs", type=int,
                        help="set the number of newly launchable pair workers")
    action.add_argument("--show", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    manifest_path = args.output_root / "manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError) as error:
        raise RuntimeError(f"cannot read campaign manifest: {error}") from error
    if not isinstance(manifest, dict) or manifest.get("schema") != SCHEMA:
        raise RuntimeError("campaign does not support dynamic launch control")
    maximum_jobs = manifest.get("jobs")
    if not isinstance(maximum_jobs, int) or isinstance(maximum_jobs, bool):
        raise RuntimeError("campaign has an invalid maximum job count")
    control_path = args.output_root / CONTROL_FILENAME
    document = read_launch_control(control_path, manifest["experiment_id"],
                                   maximum_jobs)
    if args.show:
        print(json.dumps(document, indent=2, sort_keys=True))
        return 0
    if manifest.get("status") in ("passed", "failed"):
        raise RuntimeError("completed or failed campaign cannot launch more work")
    desired_jobs = 0 if args.pause else args.jobs
    if not args.pause and (not isinstance(desired_jobs, int) or
                           desired_jobs < 1 or desired_jobs > maximum_jobs):
        raise RuntimeError(f"--jobs must be in 1..{maximum_jobs}")
    document["desired_jobs"] = desired_jobs
    document["generation"] += 1
    document["updated_at"] = now()
    write_metadata(control_path, document)
    print(json.dumps(document, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
