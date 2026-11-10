#!/usr/bin/env python3
"""Inspect, pause, or change a paired WP/SHDLT campaign launch limit."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import json
from pathlib import Path

from tools.campaigns import run_dirtygen_perf as perf_tools
from tools.campaigns import run_dirtygen_wp_epoch_campaign as campaign
from tools.campaigns import run_dirtygen_wp_epoch_gate as gate


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--pause", action="store_true")
    action.add_argument("--jobs", type=int)
    action.add_argument("--show", action="store_true")
    args = parser.parse_args(argv)
    try:
        manifest = json.loads((args.output / "manifest.json").read_text())
        control_path = args.output / "launch-control.json"
        document = json.loads(control_path.read_text())
    except (OSError, ValueError, json.JSONDecodeError) as error:
        raise RuntimeError(f"cannot read paired campaign control: {error}") from error
    if manifest.get("schema") != campaign.SCHEMA:
        raise RuntimeError("campaign does not support paired launch control")
    maximum = manifest.get("jobs")
    campaign.validate_launch_control(
        document, manifest.get("experiment_id"), maximum)
    if args.show:
        print(json.dumps(document, indent=2, sort_keys=True))
        return 0
    if manifest.get("status") in ("passed", "failed"):
        raise RuntimeError("completed or failed campaign cannot launch more work")
    desired = 0 if args.pause else args.jobs
    if not args.pause and (not isinstance(desired, int) or
                           desired < 1 or desired > maximum):
        raise RuntimeError(f"--jobs must be in 1..{maximum}")
    document["desired_jobs"] = desired
    document["generation"] += 1
    document["updated_at"] = perf_tools.now()
    gate.atomic_json(control_path, document)
    print(json.dumps(document, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
