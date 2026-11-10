#!/usr/bin/env python3
"""Rebuild and execute the 12 bounded Spike PTE/Svadu acceptance regressions."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import argparse
import hashlib
import json
import shutil
import subprocess
from pathlib import Path

from tools.audits.shdlt_isa import DIRTYGEN, sha256
from tools.shared import input_files as files


if __name__ == "__main__":
    raise SystemExit("Retired execution entrypoint; supply commands to python3 -m tools.campaigns.execute --plan PLAN --root ROOT --output STATE")
