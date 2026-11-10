#!/usr/bin/env python3
"""Inspect, pause, or change a paired WP/SHDLT campaign launch limit."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import json
from pathlib import Path

from tools.campaigns import perf as perf_tools
from tools.campaigns import wp_epoch as campaign
from tools.campaigns import wp_epoch_gate as gate


if __name__ == "__main__":
    raise SystemExit("Retired execution entrypoint; supply commands to python3 -m tools.campaigns.execute --plan PLAN --root ROOT --output STATE")
