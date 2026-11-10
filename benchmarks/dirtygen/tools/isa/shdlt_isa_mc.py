#!/usr/bin/env python3
"""Phase-2 MC build coverage and bounded, sequential ABI-v2 validation (not a performance campaign)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import argparse
import json
import subprocess
import sys
from pathlib import Path

from tools.campaigns import perf_mc as mc


def selections():
    return [(h, w, b) for h in (1, 2, 4)
            for w in ("private-strong", "private-weak", "same-pte")
            for b in ("B0", "B1", "B2", "B3")] + [
                (h, "prefilled-same-pte", b) for h in (2, 4) for b in ("B2", "B3")]


def required_runs():
    return [(1, "private-weak", b) for b in ("B0", "B1", "B2", "B3")] + [
        (h, "same-pte", b) for h in (2, 4) for b in ("B0", "B1", "B2", "B3")] + [
        (h, "prefilled-same-pte", b) for h in (2, 4) for b in ("B2", "B3")] + [
        (h, "private-strong", "B3") for h in (2, 4)]


if __name__ == "__main__":
    raise SystemExit("Retired execution entrypoint; supply commands to python3 -m tools.campaigns.execute --stage STAGE --plan PLAN --root ROOT --output STATE --control CONTROL")
