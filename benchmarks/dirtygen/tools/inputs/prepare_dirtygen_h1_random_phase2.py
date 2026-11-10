#!/usr/bin/env python3
"""Close random firmware/static inputs and emit a simulation-free run plan."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

from tools.audits import audit_dirtygen_h1_random_elf as static
from tools.reporting import dirtygen_h1_random_report as report

PATTERNS = ("uniform_random", "round_robin_burst", "random_burst")
SEEDS = (2, 17, 101)
BACKENDS = ("wp-dirty", "shdlt")


def file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(cwd: Path, *args: str) -> str:
    return subprocess.check_output(("git", *args), cwd=cwd, text=True).strip()


def gather(bench: Path, input_root: Path) -> tuple[list[dict], list[dict]]:
    artifacts = []
    commands = []
    for pattern in PATTERNS:
        for seed in SEEDS:
            frozen = report.load_input(input_root / f"{pattern}-ws{seed}")
            group = []
            for backend in BACKENDS:
                elf = bench / (f"build/perf-wp-random-epoch-v1-{pattern}-ws{seed}-"
                               f"{backend}/dirtygen_perf_wp_random_epoch.elf")
                row = static.audit_elf(elf, frozen, backend)
                artifacts.append(row)
                group.append(row)
                commands.append(["make", "perf-wp-random-epoch",
                                 f"RANDOM_PATTERN={pattern}",
                                 f"RANDOM_WORKLOAD_SEED={seed}",
                                 f"PERF_WP_BACKEND={backend}"])
            elf = bench / (f"build/perf-wp-random-no-tracking-v1-{pattern}-ws{seed}/"
                           "dirtygen_perf_wp_random_no_tracking.elf")
            reference = static.audit_elf(elf, frozen, "no-tracking")
            artifacts.append(reference)
            commands.append(["make", "perf-wp-random-no-tracking",
                             f"RANDOM_PATTERN={pattern}",
                             f"RANDOM_WORKLOAD_SEED={seed}"])
            if len({row["guest_sha256"] for row in (*group, reference)}) != 1 or \
                    len({row["timed_window_sha256"]
                         for row in (*group, reference)}) != 1:
                raise static.AuditError("backend/reference guest code differs")
    if len({row["guest_sha256"] for row in artifacts}) != 1 or \
            len({row["timed_window_sha256"] for row in artifacts}) != 1:
        raise static.AuditError("random pattern/seed guest code differs")
    return artifacts, commands


def dry_run_matrix(artifacts: list[dict] | None = None) -> dict:
    gate = []
    for pattern in PATTERNS:
        for mode in ("architecture", "rvls"):
            for backend in BACKENDS:
                gate.append({"pattern": pattern, "workload_seed": 2,
                             "mode": mode, "backend": backend,
                             "trace": "required"})
    campaign = []
    for block, order in (("E0", BACKENDS), ("E1", tuple(reversed(BACKENDS)))):
        for pattern in PATTERNS:
            for seed in SEEDS:
                for backend in order:
                    campaign.append({"block": block, "pattern": pattern,
                                     "workload_seed": seed,
                                     "mode": "architecture", "backend": backend,
                                     "trace": "disabled"})
    reference = [{"pattern": pattern, "workload_seed": seed,
                  "backend": "no-tracking", "trace": "disabled"}
                 for pattern in PATTERNS for seed in SEEDS]
    assert len(gate) == 12 and len(campaign) == 36 and len(reference) == 9
    if artifacts is not None:
        indexed = {(row["pattern"].lower(), row["workload_seed"], row["backend"]):
                   row for row in artifacts}
        for row in (*gate, *campaign, *reference):
            artifact = indexed[(row["pattern"], row["workload_seed"],
                                row["backend"])]
            row.update(simulation_seed=2, tracked_pages=128, operations=512,
                       sequence_sha256=artifact["sequence_sha256"],
                       elf=artifact["elf"], elf_sha256=artifact["elf_sha256"],
                       guest_sha256=artifact["guest_sha256"],
                       timed_window_sha256=artifact["timed_window_sha256"])
    return {"functional_gate": gate, "architecture_campaign": campaign,
            "reference": reference, "simulation_executed": False}


def verify_protected(bench: Path) -> dict:
    root = bench.parents[3]
    phase0 = bench / "build/wp-dirty/h1-random-burst-v1-20261010"
    frozen = json.loads((phase0 / "protected-inputs.json").read_text())
    initial = json.loads((phase0 / "inputs.json").read_text())
    phase1_path = phase0 / "phase1-sequences/phase1-results.json"
    phase1 = json.loads(phase1_path.read_text())
    if phase1["status"] != "PASS" or len(phase1["cases"]) != 9:
        raise static.AuditError("Phase 1 sequence evidence is incomplete")
    for case in phase1["cases"]:
        for item in case["files"].values():
            if file_hash(root / item["path"]) != item["sha256"]:
                raise static.AuditError("Phase 1 frozen input/oracle hash drift")
    for path, digest in phase1["source_files"].items():
        if file_hash(root / path) != digest:
            raise static.AuditError(f"Phase 1 generator/oracle source drift: {path}")
    indexed = {}
    for line in git(root, "ls-files", "-s", "ext/NaxSoftware",
                    "ext/riscv-isa-sim", "ext/rvls").splitlines():
        mode, digest, stage_path = line.split(maxsplit=2)
        stage, path = stage_path.split("\t", 1)
        if mode != "160000" or stage != "0":
            raise static.AuditError("top-level gitlink index format differs")
        indexed[path] = digest
    if indexed != initial["gitlinks_index"]:
        raise static.AuditError("top-level gitlink index drift")
    for row in frozen["files"]:
        path = root / row["path"]
        if file_hash(path) != row["sha256"]:
            raise static.AuditError(f"protected artifact drift: {path}")
    labels = ("perf", "no-tracking", "perf-epoch", "wp-v1", "wp-v2",
              "wp-measurement", "wp-optimized", "shdlt-optimized")
    checked = []
    for label in labels:
        old = list((phase0 / "legacy-build" / label).glob("*.elf"))
        new = list((phase0 / "phase2-legacy-rebuild-corrected" / label).glob("*.elf"))
        if len(old) != 1 or len(new) != 1 or old[0].read_bytes() != new[0].read_bytes():
            raise static.AuditError(f"legacy ELF byte drift: {label}")
        checked.append({"label": label, "sha256": file_hash(old[0]),
                        "old": str(old[0]), "rebuild": str(new[0])})
    return {"protected_artifact_count": len(frozen["files"]),
            "phase1_results_sha256": file_hash(phase1_path),
            "phase1_input_count": len(phase1["cases"]),
            "legacy_rebuild_count": len(checked), "legacy_rebuilds": checked,
            "gitlinks_index": indexed,
            "frozen_manifest_sha256": frozen["frozen_elf_manifest"]["sha256"]}


def run_related_tests(bench: Path) -> dict:
    commands = [
        [sys.executable, "-m", "py_compile",
         "tools/inputs/prepare_dirtygen_h1_random_input.py",
         "tools/reporting/dirtygen_h1_random_report.py",
         "tools/audits/audit_dirtygen_h1_random_elf.py",
         "tools/inputs/prepare_dirtygen_h1_random_phase2.py",
         "tests/test_dirtygen_h1_random_firmware_tools.py"],
        ["make", "-s", "test-h1-random-tools", "test-wp-epoch-common",
         "test-wp-epoch-measurement", "test-wp-epoch-access",
         "test-wp-epoch-rearm-optimized", "-j4"],
    ]
    records = []
    random_test_count = None
    for command in commands:
        completed = subprocess.run(command, cwd=bench, text=True,
                                   capture_output=True, check=False)
        if completed.returncode != 0:
            raise static.AuditError(
                f"related test failed: {command}: {completed.stdout}\n"
                f"{completed.stderr}")
        records.append({"command": command, "exit_code": 0,
                        "stdout_sha256": hashlib.sha256(
                            completed.stdout.encode()).hexdigest(),
                        "stderr_sha256": hashlib.sha256(
                            completed.stderr.encode()).hexdigest()})
        if command[0] == "make":
            match = re.search(r"Ran (\d+) tests", completed.stdout + completed.stderr)
            if match is None:
                raise static.AuditError("random unittest count was not emitted")
            random_test_count = int(match.group(1))
    return {"status": "PASS", "commands": records,
            "random_python_tests": random_test_count, "host_c_targets": 4}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--input-root", type=Path)
    args = parser.parse_args()
    bench = Path(__file__).resolve().parents[2]
    nax = bench.parents[1]
    root = bench.parents[3]
    input_root = args.input_root or (
        bench / "build/wp-dirty/h1-random-burst-v1-20261010/phase1-sequences")
    if args.output_dir.exists():
        raise SystemExit("refusing to overwrite Phase 2 output")
    artifacts, commands = gather(bench, input_root)
    matrix = dry_run_matrix(artifacts)
    protected = verify_protected(bench)
    tests = run_related_tests(bench)
    if git(nax, "diff", "--cached", "--name-only"):
        raise static.AuditError("NaxSoftware index unexpectedly staged")
    subprocess.run(("git", "diff", "--check"), cwd=nax, check=True)
    inputs = {"schema": "shdlt-h1-random-phase2-inputs-v1",
              "naxsoftware_head": git(nax, "rev-parse", "HEAD"),
              "top_index_gitlinks": git(root, "ls-files", "-s", "ext/NaxSoftware",
                                         "ext/riscv-isa-sim", "ext/rvls"),
              "input_root": str(input_root),
              "source_sha256": {str(path.relative_to(bench)): file_hash(path)
                                for path in (bench / "src/startup.S",
                                             bench / "src/dirtygen_perf.inc.S",
                                             bench / "src/dirtygen_perf_epoch.c",
                                             bench / "src/dirtygen_perf.c",
                                             bench / "src/dirtygen_perf_random_selection.c",
                                             bench / "include/dirtygen_perf_random.h",
                                             bench / "Makefile",
                                             bench / "tools/inputs/prepare_dirtygen_h1_random_input.py",
                                             bench / "tools/reporting/dirtygen_h1_random_report.py",
                                             bench / "tools/audits/audit_dirtygen_h1_random_elf.py",
                                             bench / "tools/inputs/prepare_dirtygen_h1_random_phase2.py",
                                             bench / "tests/test_dirtygen_h1_random_firmware_tools.py")},
              "build_commands": commands}
    results = {"schema": "shdlt-h1-random-phase2-results-v1", "status": "PASS",
               "artifact_count": len(artifacts), "epoch_elf_count": 18,
               "reference_elf_count": 9,
               "common_guest_sha256": artifacts[0]["guest_sha256"],
               "common_timed_window_sha256": artifacts[0]["timed_window_sha256"],
               "protected": protected,
               "tests": tests,
               "testbench_runs": 0, "rvls_runs": 0,
               "next_stop": "H1_RANDOM_FUNCTIONAL_GATE_READY"}
    args.output_dir.mkdir(parents=True)
    for name, data in (("phase2-inputs.json", inputs),
                       ("phase2-artifacts.json", artifacts),
                       ("phase2-static-audit.json", {
                           "status": "PASS", "elf_count": len(artifacts),
                           "common_guest_sha256": artifacts[0]["guest_sha256"],
                           "common_timed_window_sha256":
                           artifacts[0]["timed_window_sha256"]}),
                       ("phase2-test-results.json", tests),
                       ("phase2-runner-dry-run.json", matrix)):
        (args.output_dir / name).write_text(
            json.dumps(data, indent=2, sort_keys=True) + "\n")
    results["output_sha256"] = {
        path.name: file_hash(path) for path in args.output_dir.glob("*.json")}
    (args.output_dir / "phase2-results.json").write_text(
        json.dumps(results, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
