#!/usr/bin/env python3
"""Static instruction audit for the WP epoch profile."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any


class AuditError(RuntimeError):
    pass


LABEL_RE = re.compile(r"^[0-9a-f]+ <([^>]+)>:$")
ADDRESS_RE = re.compile(r"^\s*([0-9a-f]+):")


def command(*args: str) -> str:
    try:
        return subprocess.check_output(args, text=True)
    except (OSError, subprocess.CalledProcessError) as error:
        raise AuditError(f"command failed: {' '.join(args)}: {error}") from error


def symbols(elf: Path) -> dict[str, int]:
    result: dict[str, int] = {}
    for line in command("riscv64-elf-nm", "-n", str(elf)).splitlines():
        fields = line.split()
        if len(fields) >= 3:
            result[fields[2]] = int(fields[0], 16)
    return result


def disassembly(elf: Path) -> str:
    return command("riscv64-elf-objdump", "-d", str(elf))


def symbol_block(text: str, label: str) -> str:
    lines = text.splitlines()
    start = next((index for index, line in enumerate(lines)
                  if line.rstrip().endswith(f"<{label}>:")), None)
    if start is None:
        raise AuditError(f"missing symbol {label}")
    end = len(lines)
    for index in range(start + 1, len(lines)):
        if LABEL_RE.match(lines[index].strip()):
            end = index
            break
    return "\n".join(lines[start:end])


def require_order(text: str, needles: list[str], context: str) -> None:
    offset = 0
    for needle in needles:
        found = text.find(needle, offset)
        if found < 0:
            raise AuditError(f"{context} lacks ordered token {needle!r}")
        offset = found + len(needle)


def audit_trap(text: str, prefix: str) -> dict[str, Any]:
    entry = symbol_block(text, prefix + "_trap_entry")
    resume = symbol_block(text, prefix + "_trap_resume") if \
        prefix == "dirtygen_perf_wp" else entry
    if "csrrw\tsp,sscratch,sp" not in entry:
        raise AuditError("trap entry does not switch through sscratch")
    saved = {int(match.group(1)) for match in
             re.finditer(r"\bsd\s+\w+,([0-9]+)\(sp\)", entry)}
    expected = set(range(8, 256, 8))
    if saved != expected:
        raise AuditError(f"trap frame save offsets differ: {sorted(expected - saved)}")
    if prefix == "dirtygen_perf_wp":
        loaded = {int(match.group(1)) for match in
                  re.finditer(r"\bld\s+\w+,([0-9]+)\(sp\)", resume)}
        if loaded != expected - {16}:
            raise AuditError("trap frame restore offsets differ")
        if "csrrw\tsp,sscratch,sp" not in resume or "sret" not in resume:
            raise AuditError("single trap resume lacks sscratch restore/sret")
    else:
        if "sret" not in entry:
            raise AuditError("MC trap resume lacks sret")
        loaded = {int(match.group(1)) for match in
                  re.finditer(r"\bld\s+\w+,([0-9]+)\(sp\)", entry)}
        if loaded != expected - {16}:
            raise AuditError("MC trap frame restore offsets differ")
    if "csrw\tsepc" in entry or "csrw\tsepc" in resume:
        raise AuditError("fault trap path modifies sepc")
    return {"saved_registers": 31, "restored_registers": 31,
            "sscratch_switch": True, "sepc_unchanged": True,
            "sret_retry": True}


def audit_dispatch(text: str, label: str) -> dict[str, Any]:
    block = symbol_block(text, label)
    if "amoor.d.aqrl" not in block:
        raise AuditError("fault dispatcher lacks PTE amoor.d.aqrl")
    if "csrw\tsepc" in block:
        raise AuditError("fault dispatcher modifies sepc")
    require_order(block, ["amoor.d.aqrl", "fence\trw,w", ".insn\t4, 0x620",
                          "fence\tr,rw"], "PTE publish/HFENCE")
    return {"pte_amo": "amoor.d.aqrl", "release_before_hfence": True,
            "targeted_hfence": True}


def byte_range(elf: Path, start: int, end: int) -> bytes:
    if end <= start:
        raise AuditError("invalid symbol range")
    binary = command("riscv64-elf-objdump", "-s", "--start-address",
                     hex(start), "--stop-address", hex(end), str(elf))
    data = bytearray()
    for line in binary.splitlines():
        fields = line.split()
        if not fields or not re.fullmatch(r"[0-9a-f]+", fields[0]):
            continue
        for field in fields[1:5]:
            if re.fullmatch(r"[0-9a-f]{8}", field):
                data.extend(bytes.fromhex(field))
    return bytes(data[:end - start])


def paired_hash(left: Path, right: Path, start_name: str,
                end_name: str) -> str:
    digests = []
    for elf in (left, right):
        table = symbols(elf)
        if start_name not in table or end_name not in table:
            raise AuditError(f"missing paired range {start_name}..{end_name}")
        digests.append(hashlib.sha256(byte_range(
            elf, table[start_name], table[end_name])).hexdigest())
    if digests[0] != digests[1]:
        raise AuditError(f"backend code range differs: {start_name}..{end_name}")
    return digests[0]


def audit_pair(wp: Path, shdlt: Path, profile: str,
               workload: str = "repeat") -> dict[str, Any]:
    wp_text, shdlt_text = disassembly(wp), disassembly(shdlt)
    if profile == "single":
        trap = audit_trap(wp_text, "dirtygen_perf_wp")
        dispatch = audit_dispatch(wp_text, "dirtygen_perf_wp_trap_dispatch")
        workload_hash = paired_hash(wp, shdlt, "dirtygen_perf_guest_entry",
                                    "dirtygen_perf_trap_handler")
        timed_start = ("dirtygen_perf_unique_timed_start"
                       if workload == "unique"
                       else "dirtygen_perf_repeat_timed_start")
        timed = paired_hash(wp, shdlt, timed_start,
                            "dirtygen_perf_timed_end")
        fence_i = "NOT_APPLICABLE_NO_RUNTIME_GUEST_COPY"
    else:
        trap = audit_trap(wp_text, "dirtygen_perf_mc_wp")
        dispatch = audit_dispatch(wp_text,
                                  "dirtygen_perf_mc_wp_trap_dispatch")
        workload_hash = paired_hash(wp, shdlt,
                                    "dirtygen_perf_mc_guest_start",
                                    "dirtygen_perf_mc_guest_end")
        timed = paired_hash(wp, shdlt, "dirtygen_perf_mc_timed_start",
                            "dirtygen_perf_mc_timed_end")
        startup = symbol_block(wp_text, "_start")
        require_order(startup, ["dirtygen_perf_mc_boot", ".word\t0x0000100f"],
                      "MC boot/FENCE.I")
        fence_i = "PASS"
    if "amoor.d.aqrl" not in shdlt_text:
        # The shared binary contains the handler even though SHDLT does not use it.
        raise AuditError("SHDLT paired ELF lost shared WP handler")
    return {"status": "PASS", "profile": profile,
            "workload": workload,
            "wp_elf_sha256": hashlib.sha256(wp.read_bytes()).hexdigest(),
            "shdlt_elf_sha256": hashlib.sha256(shdlt.read_bytes()).hexdigest(),
            "workload_sha256": workload_hash, "timed_window_sha256": timed,
            "trap": trap, "dispatch": dispatch, "fence_i": fence_i}


def audit_matrix(root: Path) -> list[dict[str, Any]]:
    pairs: list[tuple[str, str, Path, Path]] = []
    for workload, values, marker in (("unique", (1, 8, 32, 128), "p"),
                                     ("repeat", (1, 8, 128, 4096), "o")):
        for value in values:
            base = root / f"perf-wp-epoch-v1-{workload}-{marker}{value}"
            pairs.append(("single", workload,
                          Path(str(base) + "-wp-dirty") /
                          "dirtygen_perf_wp_epoch.elf",
                          Path(str(base) + "-shdlt") /
                          "dirtygen_perf_wp_epoch.elf"))
    for harts in (1, 2, 4):
        for workload in ("private-strong", "private-weak", "same-pte"):
            base = root / f"perf-mc-wp-epoch-v1-h{harts}-{workload}"
            pairs.append(("mc", workload,
                          Path(str(base) + "-wp-dirty") /
                          "dirtygen_perf_mc_wp_epoch.elf",
                          Path(str(base) + "-shdlt") /
                          "dirtygen_perf_mc_wp_epoch.elf"))
    results = []
    for profile, workload, wp, shdlt in pairs:
        if not wp.is_file() or not shdlt.is_file():
            raise AuditError(f"matrix pair is missing: {wp} / {shdlt}")
        results.append(audit_pair(wp, shdlt, profile, workload))
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--single-wp", type=Path, required=True)
    parser.add_argument("--single-shdlt", type=Path, required=True)
    parser.add_argument("--mc-wp", type=Path, required=True)
    parser.add_argument("--mc-shdlt", type=Path, required=True)
    parser.add_argument("--matrix-root", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        result = {"schema": "shdlt-dirtygen-wp-static-audit-v1",
                  "status": "PASS",
                  "single": audit_pair(args.single_wp, args.single_shdlt,
                                       "single", "repeat"),
                  "mc": audit_pair(args.mc_wp, args.mc_shdlt, "mc",
                                   "same-pte")}
        if args.matrix_root:
            result["matrix"] = audit_matrix(args.matrix_root)
            result["matrix_pairs"] = len(result["matrix"])
        payload = json.dumps(result, indent=2, sort_keys=True) + "\n"
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(payload)
        else:
            sys.stdout.write(payload)
        return 0
    except (OSError, AuditError) as error:
        print(f"dirtygen WP static audit: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
