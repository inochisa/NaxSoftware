#!/usr/bin/env python3
"""Run the G-stage Svadu PTE-write PMP denial fixture in architecture/RVLS."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from tools.shared import input_files as files


SCRIPT = Path(__file__).resolve()
ROOT = SCRIPT.parents[6]
APP = files.path("isa.pmp_fixture", ROOT)
EXPECTED_SPIKE = "5df977d98bc2e1bff1269b59c616fef5e8d87eeb"
EXPECTED_RVLS = "8948950fd1a0f544eeee5dbd4752c4dd493e88e3"
SYMBOLS = (
    "_start", "guest_code_page", "guest_data_page", "gpt_l0",
    "control_store", "control_done", "faulting_load", "faulting_store",
    "pass", "fail",
)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def git_head(path: Path) -> str:
    return subprocess.check_output(
        ["git", "-C", str(path), "rev-parse", "HEAD"], text=True
    ).strip()


def parse_symbols(output: str) -> dict[str, int]:
    found: dict[str, int] = {}
    for line in output.splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[2] in SYMBOLS:
            found[fields[2]] = int(fields[0], 16)
    if set(found) != set(SYMBOLS):
        raise ValueError(f"missing ELF symbols: {sorted(set(SYMBOLS) - set(found))}")
    if found["_start"] != 0x80000000:
        raise ValueError("unexpected reset entry")
    if any(found[name] & 0xfff for name in ("guest_code_page", "guest_data_page", "gpt_l0")):
        raise ValueError("code, data and protected PTE page must be 4 KiB aligned")
    if len({found[name] for name in ("guest_code_page", "guest_data_page", "gpt_l0")}) != 3:
        raise ValueError("code, data and protected PTE page must be distinct")
    return found


def validate_trace(trace: str, symbols: dict[str, int]) -> dict[str, object]:
    pte_addr = symbols["gpt_l0"] + 8
    commits: dict[str, int] = {name: 0 for name in ("control_store", "pass", "fail")}
    cas_count = 0
    error_cas_count = 0
    error_store_count = 0
    for line in trace.splitlines():
        fields = line.split()
        if len(fields) >= 4 and fields[:2] == ["rv", "commit"]:
            hart = int(fields[2])
            pc = int(fields[3], 16)
            if hart != 0:
                raise ValueError("unexpected hart in H1 fixture")
            for name in commits:
                target = (symbols[name] - symbols["guest_code_page"]
                          if name == "control_store" else symbols[name])
                if pc == target:
                    commits[name] += 1
            if pc in (symbols["faulting_load"] - symbols["guest_code_page"],
                      symbols["faulting_store"] - symbols["guest_code_page"]):
                raise ValueError("PMP-denied guest access retired")
        elif len(fields) == 14 and fields[:3] == ["rv", "mmu", "pte-cas"]:
            if int(fields[7], 16) != pte_addr:
                continue
            cas_count += 1
            if int(fields[8]) != 8:
                raise ValueError("wrong implicit PTE CAS width")
            error = int(fields[12])
            updated = int(fields[13])
            if not error and updated:
                raise ValueError("PMP-denied PTE CAS succeeded")
            error_cas_count += error
        elif len(fields) == 8 and fields[:3] == ["rv", "mmu", "store"]:
            if int(fields[4], 16) != pte_addr:
                continue
            if int(fields[5]) != 8 or int(fields[7]) != 1:
                raise ValueError("PMP-denied PTE produced a successful implicit store")
            error_store_count += 1
    if commits != {"control_store": 1, "pass": 1, "fail": 0}:
        raise ValueError(f"unexpected control/pass/fail commits: {commits}")
    return {
        "control_guest_store_committed": True,
        "faulting_guest_access_retired": False,
        "firmware_pte_and_data_oracle": "VERIFIED_BY_PASS",
        "pte_address": f"0x{pte_addr:x}",
        "pte_cas_attempts": cas_count,
        "pte_cas_error_attempts": error_cas_count,
        "implicit_store_errors": error_store_count,
        "successful_implicit_pte_stores": 0,
    }


def run_logged(command: list[str], log: Path, *, cwd: Path = ROOT,
               env: dict[str, str] | None = None, timeout: int | None = None) -> int:
    with log.open("w", encoding="utf-8") as stream:
        stream.write("COMMAND: " + " ".join(command) + "\n")
        stream.flush()
        try:
            completed = subprocess.run(command, cwd=cwd, env=env, stdout=stream,
                                       stderr=subprocess.STDOUT, timeout=timeout, check=False)
            stream.write(f"\nCOMMAND_EXIT_CODE={completed.returncode}\n")
            return completed.returncode
        except subprocess.TimeoutExpired:
            stream.write("\nCOMMAND_TIMEOUT\n")
            return 124


def run(output: Path, timeout: int,
        expected_rvls_head: str = EXPECTED_RVLS) -> dict[str, object]:
    if output.exists():
        raise ValueError(f"refusing to overwrite {output}")
    heads = {name: git_head(ROOT / path) for name, path in (
        ("vexiiriscv", "."), ("naxsoftware", "ext/NaxSoftware"),
        ("spike", "ext/riscv-isa-sim"), ("rvls", "ext/rvls"),
    )}
    if heads["spike"] != EXPECTED_SPIKE or heads["rvls"] != expected_rvls_head:
        raise ValueError("independent Svadu Spike/RVLS heads are required")
    rvls_library = files.path("isa.rvls_library", ROOT)
    if not rvls_library.is_file():
        raise ValueError("RVLS shared library is missing")
    output.mkdir(parents=True)
    result: dict[str, object] = {
        "schema": "independent-svadu-pmp-pte-fault-v1", "status": "INCOMPLETE",
        "heads": heads, "seed": 2, "cpu_count": 1, "pmp_entries": 2,
        "pmp_granularity": 4096, "fail_after": 20_000_000,
        "expected_rvls_head": expected_rvls_head,
        "rvls_library_sha256": sha256(rvls_library),
        "source_sha256": sha256(APP / files.value("isa.pmp_fixture_source")),
        "makefile_sha256": sha256(APP / "makefile"),
        "runner_sha256": sha256(SCRIPT), "modes": {},
    }
    result_file = output / "results.json"

    def save() -> None:
        temporary = result_file.with_suffix(".json.tmp")
        temporary.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        temporary.replace(result_file)

    save()
    build_dir = output / "firmware-build"
    build = ["make", "-C", str(APP), "compile", f"OBJDIR={build_dir}",
             "MARCH=rv64gch", "MABI=lp64d", "RISCV_PATH=/usr",
             "RISCV_NAME=riscv64-elf"]
    result["build_command"] = build
    if run_logged(build, output / "build.log") != 0:
        result["status"] = "FAIL_BUILD"
        save()
        return result
    elf = build_dir / files.value("isa.pmp_fixture_elf")
    result["elf_sha256"] = sha256(elf)
    symbols = parse_symbols(subprocess.check_output(
        ["riscv64-elf-nm", "-n", str(elf)], text=True
    ))
    result["symbols"] = {key: f"0x{value:x}" for key, value in symbols.items()}
    (output / "disassembly.txt").write_text(subprocess.check_output(
        ["riscv64-elf-objdump", "-dr", str(elf)], text=True
    ), encoding="utf-8")
    save()
    mill = shutil.which("mill")
    if mill is None:
        raise ValueError("mill launcher is missing")
    for mode in ("architecture", "rvls"):
        name = f"svadu-pmp-pte-{mode}-{result['elf_sha256'][:8]}"
        workspace = output / "sim" / mode
        command = [
            "bash", mill, "--no-server", "Test[2.13.12].runMain",
            "vexiiriscv.tester.TestBench", "--xlen=64",
            "--with-isa=i,m,a,f,d,c,h,zicntr,svadu", "--lsu-l1",
            "--pmp-size=2", "--pmp-granularity=4096", "--cpu-count=1",
            "--reset-vector=0x80000000", f"--load-elf={elf}", f"--name={name}",
            "--seed=2", "--pass-policy=all", "--fail-policy=any", "--no-stdin",
            "--with-rvls-log", "--fail-after=20000000",
        ]
        command.append("--no-rvls-check" if mode == "architecture" else "--with-spike-log")
        started = time.monotonic()
        exit_code = run_logged(command, output / f"{mode}-console.log",
                               env=dict(os.environ, SPINALSIM_WORKSPACE=str(workspace),
                                        MILL_WORKSPACE_ROOT=str(ROOT)),
                               timeout=timeout)
        record: dict[str, object] = {
            "command": command, "exit_code": exit_code,
            "wall_seconds": round(time.monotonic() - started, 3),
            "console_sha256": sha256(output / f"{mode}-console.log"),
        }
        result["modes"][mode] = record
        save()
        if exit_code != 0:
            result["status"] = f"FAIL_{mode.upper()}"
            save()
            return result
        try:
            trace_path = workspace / "TestBenchDut" / name / "tracer.log"
            trace = trace_path.read_text(encoding="utf-8")
            record["trace_sha256"] = sha256(trace_path)
            record["trace_check"] = validate_trace(trace, symbols)
            if mode == "rvls":
                record["spike_log_sha256"] = sha256(
                    workspace / "TestBenchDut" / name / "spike.log"
                )
                record["rvls_final_drain"] = "PASS_BY_PROCESS_EXIT"
        except (OSError, ValueError) as error:
            record["trace_error"] = str(error)
            result["status"] = f"FAIL_{mode.upper()}_TRACE"
            save()
            return result
        save()
    result["status"] = "PASS"
    save()
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=1800)
    parser.add_argument("--expected-rvls-head", default=EXPECTED_RVLS,
                        help="exact RVLS commit to test; defaults to the historical fixture")
    args = parser.parse_args()
    try:
        result = run(args.output.resolve(), args.timeout, args.expected_rvls_head)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"preflight failed: {error}", file=sys.stderr)
        return 2
    print(json.dumps({"status": result["status"], "output": str(args.output)}, indent=2))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
