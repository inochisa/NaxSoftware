#!/usr/bin/env python3
"""Build/run corrected tests without touching the legacy matrix or its ELF files."""
from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import dataclasses
import json
import os
import signal
import subprocess
import time
import uuid
from pathlib import Path

from tools.audits.shdlt_isa import ROOT, NAX, DIRTYGEN
from tools.reporting.shdlt_isa import inspect_elf
from tools.shared import input_files as files

FAMILIES = {
    "smoke": (files.value("isa.smoke_app"), files.value("isa.smoke_image"),
              "load_only log_off predirty widths nonzero_index freeze reset_resume".split()),
    "race": (files.value("isa.race_app"), files.value("isa.race_image"),
             "different_pages buffer_isolation same_pte same_cacheline_ptes".split()),
    "ctc": (files.value("isa.ctc_app"), files.value("isa.ctc_image"),
            "pte_cache_hit_miss remote_pte_reread ownership_transfer coherence_pressure cas_retry hfence_before_after hfence_gpa hfence_vmid hfence_global fence_hart_isolation".split()),
}


@dataclasses.dataclass(frozen=True)
class Selection:
    family: str
    case: str
    harts: int
    producer_delay: int = 0
    consumer_delay: int = 0

    @property
    def name(self) -> str:
        return f"{self.family}-h{self.harts}-{self.case}-p{self.producer_delay}-c{self.consumer_delay}"


def selections(stress: bool = False) -> list[Selection]:
    result = [Selection(family, case, harts) for family, (_, _, cases) in FAMILIES.items()
              for harts in (2, 4) for case in cases]
    if stress:
        result += [Selection(family, case, harts, p, c)
                   for family, case in (("smoke", "widths"), ("ctc", "cas_retry"))
                   for harts in (2, 4) for p, c in ((65536, 0), (0, 65536))]
    return result


def write_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def make_command(selection: Selection, build: Path, profile: str) -> list[str]:
    directory, _, _ = FAMILIES[selection.family]
    return ["make", "-C", str(NAX / directory), f"PROFILE={profile}",
            f"CPU_COUNT={selection.harts}", f"CASE={selection.case}", f"OBJDIR={build}",
            f"PRODUCER_DELAY={selection.producer_delay}", f"CONSUMER_DELAY={selection.consumer_delay}", "all"]


def legacy_elf(selection: Selection) -> Path:
    directory, image, _ = FAMILIES[selection.family]
    if selection.family == "smoke":
        subdir = (f"cpu2s_rv64gc_{selection.case}_shdlt" if selection.harts == 2
                  else f"final4_{selection.case}")
    else:
        subdir = f"cpu{selection.harts}_{selection.case}"
    return NAX / directory / "build" / subdir / f"{image}.elf"


if __name__ == "__main__":
    raise SystemExit("Retired execution entrypoint; supply commands to python3 -m tools.campaigns.execute --stage STAGE --plan PLAN --root ROOT --output STATE --control CONTROL")
