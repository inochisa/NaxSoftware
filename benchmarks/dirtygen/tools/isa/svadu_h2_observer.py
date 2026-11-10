#!/usr/bin/env python3
"""Build and run the independent-Svadu H2 shared-PTE observer fixture."""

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
DIRTYGEN = SCRIPT.parents[2]
ROOT = SCRIPT.parents[6]
SOURCE = files.path("isa.h2_observer_source", DIRTYGEN)
EXPECTED_SPIKE = "5df977d98bc2e1bff1269b59c616fef5e8d87eeb"
EXPECTED_RVLS = "8948950fd1a0f544eeee5dbd4752c4dd493e88e3"
SYMBOLS = (
    "_start", "guest_code_page", "guest_data_page", "sync_page", "gpt_l0",
    "observer_initial_load", "writer_store", "observer_readback_load",
    "observer_store", "pass", "fail",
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


def symbols_from_nm(output: str) -> dict[str, int]:
    symbols: dict[str, int] = {}
    for line in output.splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[2] in SYMBOLS:
            symbols[fields[2]] = int(fields[0], 16)
    if set(symbols) != set(SYMBOLS):
        raise ValueError(f"missing ELF symbols: {sorted(set(SYMBOLS) - set(symbols))}")
    if symbols["_start"] != 0x80000000:
        raise ValueError("unexpected reset entry")
    if symbols["guest_code_page"] & 0xFFF:
        raise ValueError("guest code is not page-aligned")
    if symbols["guest_data_page"] & 0xFFF or symbols["sync_page"] & 0xFFF:
        raise ValueError("guest data/sync are not page-aligned")
    if symbols["gpt_l0"] & 0xFFF:
        raise ValueError("G-stage leaf table is not page-aligned")
    if symbols["guest_data_page"] == symbols["sync_page"]:
        raise ValueError("guest data and synchronization share a physical page")
    return symbols


def validate_trace(trace: str, symbols: dict[str, int]) -> dict[str, object]:
    guest_base = symbols["guest_code_page"]
    critical = {
        "observer_initial_load": (0, symbols["observer_initial_load"] - guest_base),
        "writer_store": (1, symbols["writer_store"] - guest_base),
        "observer_readback_load": (0, symbols["observer_readback_load"] - guest_base),
        "observer_store": (0, symbols["observer_store"] - guest_base),
    }
    seen: dict[str, list[int]] = {name: [] for name in critical}
    passes: set[int] = set()
    failures: set[int] = set()
    pte_address = symbols["gpt_l0"] + 8
    cas: list[dict[str, int]] = []
    pte_stores: list[dict[str, int]] = []
    for index, line in enumerate(trace.splitlines()):
        fields = line.split()
        if len(fields) >= 4 and fields[:2] == ["rv", "commit"]:
            hart = int(fields[2])
            pc = int(fields[3], 16)
            for name, target in critical.items():
                if (hart, pc) == target:
                    seen[name].append(index)
            if pc == symbols["pass"]:
                passes.add(hart)
            if pc == symbols["fail"]:
                failures.add(hart)
        elif len(fields) == 14 and fields[:3] == ["rv", "mmu", "pte-cas"]:
            if int(fields[7], 16) == pte_address:
                cas.append({
                    "hart": int(fields[3]), "source": int(fields[4]),
                    "attempt": int(fields[5]), "width": int(fields[8]),
                    "expected": int(fields[9], 16),
                    "desired": int(fields[10], 16),
                    "observed": int(fields[11], 16),
                    "error": int(fields[12]), "updated": int(fields[13]),
                })
        elif len(fields) == 8 and fields[:3] == ["rv", "mmu", "store"]:
            if int(fields[4], 16) == pte_address:
                pte_stores.append({
                    "hart": int(fields[3]), "width": int(fields[5]),
                    "value": int(fields[6], 16),
                    "error": int(fields[7]),
                })

    if any(len(points) != 1 for points in seen.values()):
        raise ValueError(f"guest access commits missing or repeated: {seen}")
    ordered = [seen[name][0] for name in critical]
    if ordered != sorted(ordered) or len(set(ordered)) != len(ordered):
        raise ValueError(f"guest access order is wrong: {seen}")
    if passes != {0, 1} or failures:
        raise ValueError(f"all-hart terminal verdict is wrong: pass={passes}, fail={failures}")
    if not cas:
        raise ValueError("no shared-PTE A/D update was observed")
    if any(event["width"] != 8 or event["error"] for event in cas):
        raise ValueError("shared-PTE CAS width or error is wrong")
    successes = [event for event in cas if event["updated"] == 1]
    mismatches = [event for event in cas if event["updated"] == 0]
    if any(event["expected"] != event["observed"] for event in successes):
        raise ValueError("successful CAS did not match the complete observed PTE")
    if any(event["expected"] == event["observed"] for event in mismatches):
        raise ValueError("non-updating CAS lacks an observed mismatch")
    if [(event["hart"], event["desired"]) for event in successes] != [
        (event["hart"], event["value"]) for event in pte_stores
    ]:
        raise ValueError("successful CAS and architectural PTE stores differ")
    if any(event["width"] != 8 or event["error"] for event in pte_stores):
        raise ValueError("architectural PTE store width is wrong")
    expected_final = ((symbols["guest_data_page"] >> 12) << 10) | 0xD7
    if not successes or successes[-1]["desired"] != expected_final:
        raise ValueError("last successful PTE update lost A/D or another PTE bit")
    return {
        "guest_commit_order": list(critical),
        "both_harts_committed_pass": True,
        "shared_pte_address": f"0x{pte_address:x}",
        "pte_cas_success": len(successes),
        "pte_cas_mismatch": len(mismatches),
        "pte_cas_mismatch_status": "OBSERVED" if mismatches else "NOT_OBSERVED",
        "architectural_pte_stores": len(pte_stores),
        "expected_final_pte": f"0x{expected_final:x}",
        "final_pte_and_data": "VERIFIED_BY_FIRMWARE",
    }


def run_logged(command: list[str], log: Path, *, env: dict[str, str] | None = None,
               timeout: int | None = None) -> int:
    with log.open("w", encoding="utf-8") as stream:
        stream.write("COMMAND: " + " ".join(command) + "\n")
        stream.flush()
        try:
            result = subprocess.run(command, cwd=ROOT, env=env, stdout=stream,
                                    stderr=subprocess.STDOUT, timeout=timeout,
                                    check=False)
            stream.write(f"\nCOMMAND_EXIT_CODE={result.returncode}\n")
            return result.returncode
        except subprocess.TimeoutExpired:
            stream.write("\nCOMMAND_TIMEOUT\n")
            return 124


def run(output: Path, timeout: int,
        expected_rvls_head: str = EXPECTED_RVLS) -> dict[str, object]:
    if output.exists():
        raise ValueError(f"refusing to overwrite {output}")
    heads = {
        "vexiiriscv": git_head(ROOT),
        "naxsoftware": git_head(ROOT / "ext/NaxSoftware"),
        "spike": git_head(ROOT / "ext/riscv-isa-sim"),
        "rvls": git_head(ROOT / "ext/rvls"),
    }
    if heads["spike"] != EXPECTED_SPIKE or heads["rvls"] != expected_rvls_head:
        raise ValueError("independent Svadu Spike/RVLS heads are required")
    rvls_library = files.path("isa.rvls_library", ROOT)
    if not rvls_library.is_file():
        raise ValueError("RVLS shared library is missing")
    output.mkdir(parents=True)
    elf = output / "shared_pte_observer.elf"
    compiler = [
        "riscv64-elf-gcc", "-march=rv64gch_zicntr", "-mabi=lp64d",
        "-nostdlib", "-nostartfiles", "-Wl,-Ttext=0x80000000",
        "-Wl,-e,_start", "-Wl,--build-id=none",
        "-Wl,-z,max-page-size=4096", "-o", str(elf), str(SOURCE),
    ]
    result: dict[str, object] = {
        "schema": "independent-svadu-h2-observer-v1",
        "status": "INCOMPLETE", "heads": heads,
        "source_sha256": sha256(SOURCE), "runner_sha256": sha256(SCRIPT),
        "seed": 2, "cpu_count": 2, "fail_after": 20_000_000,
        "expected_rvls_head": expected_rvls_head,
        "rvls_library_sha256": sha256(rvls_library),
        "compiler_command": compiler, "modes": {},
    }
    result_file = output / "results.json"

    def save() -> None:
        temporary = result_file.with_suffix(".json.tmp")
        temporary.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        temporary.replace(result_file)

    save()
    if run_logged(compiler, output / "build.log") != 0:
        result["status"] = "FAIL_BUILD"
        save()
        return result
    result["elf_sha256"] = sha256(elf)
    nm = subprocess.check_output(["riscv64-elf-nm", "-n", str(elf)], text=True)
    symbols = symbols_from_nm(nm)
    result["symbols"] = {key: f"0x{value:x}" for key, value in symbols.items()}
    (output / "disassembly.txt").write_text(subprocess.check_output(
        ["riscv64-elf-objdump", "-dr", str(elf)], text=True
    ), encoding="utf-8")
    save()
    for mode in ("architecture", "rvls"):
        name = f"svadu-h2-observer-{mode}-{result['elf_sha256'][:8]}"
        workspace = output / "sim" / mode
        mill = shutil.which("mill")
        if mill is None:
            raise ValueError("mill launcher is missing")
        command = [
            "bash", mill, "--no-server", "Test[2.13.12].runMain",
            "vexiiriscv.tester.TestBench", "--xlen=64",
            "--with-isa=i,m,a,f,d,c,h,zicntr,svadu", "--lsu-l1",
            "--cpu-count=2", "--reset-vector=0x80000000",
            f"--load-elf={elf}", f"--name={name}", "--seed=2",
            "--pass-policy=all", "--fail-policy=any", "--no-stdin",
            "--with-rvls-log", "--fail-after=20000000",
        ]
        if mode == "architecture":
            command.append("--no-rvls-check")
        else:
            command.append("--with-spike-log")
        env = dict(os.environ, SPINALSIM_WORKSPACE=str(workspace),
                   MILL_WORKSPACE_ROOT=str(ROOT))
        started = time.monotonic()
        exit_code = run_logged(command, output / f"{mode}-console.log",
                               env=env, timeout=timeout)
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
        trace = workspace / "TestBenchDut" / name / "tracer.log"
        if not trace.is_file():
            result["status"] = f"FAIL_{mode.upper()}_TRACE_MISSING"
            save()
            return result
        record["trace_sha256"] = sha256(trace)
        try:
            record["trace_check"] = validate_trace(trace.read_text(encoding="utf-8"), symbols)
        except ValueError as error:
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
    output = args.output.resolve()
    try:
        result = run(output, args.timeout, args.expected_rvls_head)
    except (OSError, subprocess.CalledProcessError, ValueError) as error:
        print(f"preflight failed: {error}", file=sys.stderr)
        return 2
    print(json.dumps({"status": result["status"], "output": str(output)}))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
