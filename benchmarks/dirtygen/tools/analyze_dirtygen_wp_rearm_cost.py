#!/usr/bin/env python3
"""Reconstruct the frozen WP/SHDLT measurement rearm instruction path.

This tool is deliberately read-only with respect to the benchmark evidence.  It
uses the frozen ELF/report/trace hashes in the stage-1 input file and writes new
analysis artifacts only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path
from typing import Any, Iterable


SCHEMA = "shdlt-dirtygen-wp-rearm-static-path-v1"
VALUES = (1, 8, 32, 128)
BACKENDS = ("wp-dirty", "shdlt")
EXPECTED_INPUT_SHA256 = (
    "5bd806bf6586ca577d17d00d0fd4557b8e902a1f4a171b309080538125440fea"
)
INSTRUCTION_RE = re.compile(
    r"^\s*([0-9a-fA-F]+):\s+([0-9a-fA-F]{8})\s+([.a-zA-Z0-9_]+)"
    r"(?:\s+(.*?))?\s*$"
)


class RearmCostError(RuntimeError):
    pass


def sha256(path: Path) -> str:
    if not path.is_file():
        raise RearmCostError(f"input does not exist: {path}")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text())
    except (OSError, ValueError, json.JSONDecodeError) as error:
        raise RearmCostError(f"cannot load {path}: {error}") from error
    if not isinstance(value, dict):
        raise RearmCostError(f"JSON input is not an object: {path}")
    return value


def require_hash(path: Path, expected: str, context: str) -> str:
    actual = sha256(path)
    if actual != expected:
        raise RearmCostError(
            f"{context} hash differs: expected {expected}, got {actual}: {path}"
        )
    return actual


def command(*args: str, binary: bool = False) -> str | bytes:
    try:
        return subprocess.check_output(args, text=not binary)
    except (OSError, subprocess.CalledProcessError) as error:
        raise RearmCostError(f"command failed: {' '.join(args)}: {error}") from error


def git_blob(repo: Path, head: str, path: str) -> bytes:
    value = command("git", "-C", str(repo), "show", f"{head}:{path}", binary=True)
    assert isinstance(value, bytes)
    return value


def parse_symbols(text: str) -> dict[str, int]:
    result: dict[str, int] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        try:
            result[parts[2]] = int(parts[0], 16)
        except ValueError:
            continue
    return result


def parse_disassembly(text: str) -> list[dict[str, Any]]:
    result = []
    for line in text.splitlines():
        match = INSTRUCTION_RE.match(line)
        if not match:
            continue
        result.append({
            "address": int(match.group(1), 16),
            "encoding": match.group(2).lower(),
            "mnemonic": match.group(3),
            "operands": (match.group(4) or "").strip(),
            "line": line,
        })
    if not result:
        raise RearmCostError("objdump contains no parseable instructions")
    return result


def instruction_map(instructions: Iterable[dict[str, Any]]) \
        -> dict[int, dict[str, Any]]:
    return {item["address"]: item for item in instructions}


def address(value: int) -> str:
    return f"0x{value:016x}"


def dense_bitmap(pages: int) -> tuple[int, int]:
    if not 0 <= pages <= 128:
        raise RearmCostError(f"page count is out of range: {pages}")
    low = (1 << min(pages, 64)) - 1 if pages else 0
    high_pages = max(0, pages - 64)
    high = (1 << high_pages) - 1 if high_pages else 0
    return low, high


def bitmap_work(bitmap: Iterable[int]) -> dict[str, int]:
    words = tuple(bitmap)
    if len(words) != 2:
        raise RearmCostError("rearm bitmap must contain exactly two 64-bit words")
    set_bits = 0
    shifts = 0
    for raw_word in words:
        if raw_word < 0 or raw_word >= (1 << 64):
            raise RearmCostError("bitmap word is outside uint64_t")
        pending = raw_word
        while pending:
            bit = 0
            value = pending
            while (value & 1) == 0:
                value >>= 1
                bit += 1
            pending &= ~(1 << bit)
            set_bits += 1
            shifts += bit
    return {
        "bitmap_words_read": 2,
        "set_bit_searches": set_bits,
        "shift_loop_iterations": shifts,
        "target_pte_loads": set_bits,
        "target_pte_stores": set_bits,
        "metrics_loads": set_bits,
        "metrics_stores": set_bits,
        "page_bounds_checks": set_bits,
        "pending_checks": set_bits + 2,
    }


def commit_model(backend: str, bitmap: Iterable[int],
                 outside_function_commits: int = 15) -> dict[str, int]:
    if backend not in BACKENDS:
        raise RearmCostError(f"unknown backend: {backend}")
    work = bitmap_work(bitmap)
    fixed = 17 if backend == "wp-dirty" else 20
    function_commits = (
        fixed + 20 * work["set_bit_searches"]
        + 4 * work["shift_loop_iterations"]
    )
    return {
        **work,
        "function_fixed_commits": fixed,
        "per_page_baseline_commits": 20,
        "per_shift_commits": 4,
        "function_commits": function_commits,
        "outside_function_timed_commits": outside_function_commits,
        "complete_timestamp_interval_commits": (
            function_commits + outside_function_commits
        ),
    }


def _require_instruction(by_pc: dict[int, dict[str, Any]], pc: int,
                         mnemonic: str, context: str,
                         operand: str | None = None) -> None:
    item = by_pc.get(pc)
    if item is None or item["mnemonic"] != mnemonic or (
            operand is not None and operand not in item["operands"]):
        actual = None if item is None else (
            f"{item['mnemonic']} {item['operands']}")
        raise RearmCostError(
            f"{context} differs at {address(pc)}: expected {mnemonic} "
            f"{operand or ''}, got {actual}"
        )


def _calls_to(instructions: Iterable[dict[str, Any]], symbol: str) \
        -> list[dict[str, Any]]:
    marker = f"<{symbol}>"
    return [item for item in instructions
            if item["mnemonic"] in {"jal", "call"}
            and marker in item["operands"]]


def audit_elf_disassembly(nm_text: str, objdump_text: str) -> dict[str, Any]:
    symbols = parse_symbols(nm_text)
    required_symbols = ("read_cycle_ordered", "dirtygen_perf_collect",
                        "dirtygen_wp_rearm_from_bitmap")
    missing = [name for name in required_symbols if name not in symbols]
    if missing:
        raise RearmCostError(f"ELF lacks required symbols: {missing}")
    instructions = parse_disassembly(objdump_text)
    by_pc = instruction_map(instructions)
    cycle_reader = symbols["read_cycle_ordered"]
    rearm = symbols["dirtygen_wp_rearm_from_bitmap"]

    helper_shape = (
        (0x0, "fence", "rw,i"),
        (0x4, "rdcycle", None),
        (0x8, "fence", "i,rw"),
        (0xc, "ret", None),
    )
    for offset, mnemonic, operand in helper_shape:
        _require_instruction(by_pc, cycle_reader + offset, mnemonic,
                             "ordered cycle helper", operand)

    expected_rearm = {
        0x00: ("beqz", None), 0x04: ("li", None),
        0x08: ("beq", None), 0x0c: ("ld", "8(a5)"),
        0x10: ("add", None), 0x14: ("sd", "8(a5)"),
        0x18: ("ret", None), 0x1c: ("li", "132"),
        0x20: ("li", "0"), 0x24: ("li", "1"),
        0x28: ("not", None), 0x2c: ("li", "64"),
        0x30: ("ld", "0(a2)"), 0x34: ("bnez", None),
        0x38: ("addi", "8"), 0x3c: ("bne", None),
        0x40: ("ret", None), 0x44: ("li", "128"),
        0x48: ("j", None), 0x4c: ("li", "64"),
        0x50: ("j", None), 0x54: ("srli", None),
        0x58: ("addi", "1"), 0x5c: ("andi", "1"),
        0x60: ("beqz", None), 0x64: ("add", None),
        0x68: ("sll", None), 0x6c: ("not", None),
        0x70: ("and", None), 0x74: ("bgeu", None),
        0x78: ("slli", "0x3"), 0x7c: ("add", None),
        0x80: ("ld", "0(a4)"), 0x84: ("and", None),
        0x88: ("sd", "0(a4)"), 0x8c: ("ld", "0(a5)"),
        0x90: ("addi", "1"), 0x94: ("sd", "0(a5)"),
        0x98: ("j", None), 0x9c: ("mv", None),
        0xa0: ("li", "0"), 0xa4: ("j", None),
        0xa8: ("ld", "8(a5)"), 0xac: ("addi", "1"),
        0xb0: ("sd", "8(a5)"), 0xb4: ("j", None),
    }
    for offset, (mnemonic, operand) in expected_rearm.items():
        _require_instruction(by_pc, rearm + offset, mnemonic,
                             "measurement rearm CFG", operand)

    rearm_calls = _calls_to(instructions, "dirtygen_wp_rearm_from_bitmap")
    if len(rearm_calls) != 1:
        raise RearmCostError(
            f"expected one rearm call, found {len(rearm_calls)}")
    rearm_call = rearm_calls[0]["address"]
    cycle_calls = sorted(_calls_to(instructions, "read_cycle_ordered"),
                         key=lambda item: item["address"])
    before = [item for item in cycle_calls if item["address"] < rearm_call]
    after = [item for item in cycle_calls if item["address"] > rearm_call]
    if not before or not after:
        raise RearmCostError("rearm is not bracketed by ordered cycle reads")
    pre_call = before[-1]["address"]
    post_call = after[0]["address"]

    caller_between = [item for item in instructions
                      if pre_call < item["address"] <= rearm_call]
    caller_after = [item for item in instructions
                    if rearm_call < item["address"] <= post_call]
    if any(item["mnemonic"].startswith("b") or item["mnemonic"] == "j"
           for item in caller_between + caller_after):
        raise RearmCostError("unexpected branch in rearm timestamp caller path")
    helper_tail = 2
    helper_prefix = 1
    outside = helper_tail + len(caller_between) + len(caller_after) + helper_prefix
    if outside != 15:
        raise RearmCostError(
            f"unexpected fixed timestamp interval work: {outside}")

    release = post_call + 8
    hfence = post_call + 12
    acquire = post_call + 16
    _require_instruction(by_pc, release, "fence", "release fence", "rw,w")
    _require_instruction(by_pc, hfence, ".insn", "HFENCE.GVMA", "0x62000073")
    _require_instruction(by_pc, acquire, "fence", "acquire fence", "r,rw")

    function_bytes = b"".join(
        bytes.fromhex(by_pc[rearm + offset]["encoding"])
        for offset in sorted(expected_rearm)
    )
    return {
        "status": "PASS",
        "symbols": {
            "read_cycle_ordered": address(cycle_reader),
            "dirtygen_perf_collect": address(symbols["dirtygen_perf_collect"]),
            "dirtygen_wp_rearm_from_bitmap": address(rearm),
        },
        "function_range": {
            "start": address(rearm), "last_instruction": address(rearm + 0xb4),
            "instruction_count_static": len(expected_rearm),
            "instruction_bytes_sha256": hashlib.sha256(function_bytes).hexdigest(),
            "first_set_bit_inlined": True,
            "out_of_line_callees": [],
        },
        "key_pcs": {
            "bitmap_word_load": address(rearm + 0x30),
            "pending_check": address(rearm + 0x34),
            "bit_shift": address(rearm + 0x54),
            "page_bounds_check": address(rearm + 0x74),
            "target_pte_load": address(rearm + 0x80),
            "target_pte_store": address(rearm + 0x88),
            "metrics_load": address(rearm + 0x8c),
            "metrics_store": address(rearm + 0x94),
        },
        "timing_boundary": {
            "pre_cycle_call": address(pre_call),
            "start_rdcycle": address(cycle_reader + 4),
            "rearm_call": address(rearm_call),
            "post_cycle_call": address(post_call),
            "end_rdcycle": address(cycle_reader + 4),
            "fixed_commits_outside_function": outside,
            "fixed_commit_breakdown": {
                "first_cycle_helper_tail": helper_tail,
                "caller_argument_setup_and_rearm_call": len(caller_between),
                "post_rearm_cycle_call": len(caller_after),
                "second_cycle_helper_prefix": helper_prefix,
            },
            "release_fence": address(release),
            "hfence_gvma": address(hfence),
            "acquire_fence": address(acquire),
            "release_hfence_acquire_inside_rearm_cycles": False,
        },
    }


def trace_commit_pc(line: str) -> int | None:
    if not line.startswith("rv commit 0 "):
        return None
    parts = line.split()
    if len(parts) < 5:
        return None
    try:
        return int(parts[3], 16)
    except ValueError as error:
        raise RearmCostError(f"invalid trace commit PC: {line.rstrip()}") from error


def parse_trace_intervals(lines: Iterable[str], audit: dict[str, Any]) \
        -> list[dict[str, int]]:
    timing = audit["timing_boundary"]
    key_pcs = {key: int(value, 16) for key, value in audit["key_pcs"].items()}
    pc_counter_names = {
        "bitmap_word_load": "bitmap_words_read",
        "pending_check": "pending_checks",
        "bit_shift": "shift_loop_iterations",
        "page_bounds_check": "page_bounds_checks",
        "target_pte_load": "target_pte_loads",
        "target_pte_store": "target_pte_stores",
        "metrics_load": "metrics_loads",
        "metrics_store": "metrics_stores",
    }
    pre_call = int(timing["pre_cycle_call"], 16)
    rearm_call = int(timing["rearm_call"], 16)
    post_call = int(timing["post_cycle_call"], 16)
    cycle_reader = int(audit["symbols"]["read_cycle_ordered"], 16)
    rdcycle = cycle_reader + 4
    state = "idle"
    current: dict[str, int] | None = None
    result = []
    function_active = False
    post_seen = False
    for line in lines:
        pc = trace_commit_pc(line)
        if pc is None:
            continue
        if state == "idle":
            if pc == pre_call:
                state = "await-start-rdcycle"
            continue
        if state == "await-start-rdcycle":
            if pc == pre_call:
                raise RearmCostError("nested rearm timing pre-call")
            if pc == rdcycle:
                current = {
                    "complete_timestamp_interval_commits": 0,
                    "function_commits": 0,
                    "bitmap_words_read": 0,
                    "pending_checks": 0,
                    "shift_loop_iterations": 0,
                    "page_bounds_checks": 0,
                    "target_pte_loads": 0,
                    "target_pte_stores": 0,
                    "metrics_loads": 0,
                    "metrics_stores": 0,
                }
                state = "interval"
            continue
        assert current is not None
        if state != "interval":
            raise AssertionError(state)
        if pc == pre_call:
            raise RearmCostError("nested rearm timestamp interval")
        if pc == rdcycle and post_seen:
            if function_active:
                raise RearmCostError("timestamp ended before rearm returned")
            result.append(current)
            state = "idle"
            current = None
            post_seen = False
            continue
        current["complete_timestamp_interval_commits"] += 1
        if pc == rearm_call:
            if function_active:
                raise RearmCostError("nested rearm function call")
            function_active = True
            continue
        if pc == post_call:
            if not function_active:
                raise RearmCostError("post timestamp call without rearm")
            function_active = False
            post_seen = True
            continue
        if function_active:
            current["function_commits"] += 1
            for key, key_pc in key_pcs.items():
                if pc == key_pc:
                    current[pc_counter_names[key]] += 1
    if state != "idle" or current is not None:
        raise RearmCostError("unterminated rearm timestamp interval")
    return result


def report_bitmaps(report: dict[str, Any], expected_pages: int) \
        -> list[dict[str, Any]]:
    try:
        samples = report["samples"]["samples"]
    except (KeyError, TypeError) as error:
        raise RearmCostError("report lacks samples.samples") from error
    expected = dense_bitmap(expected_pages)
    result = []
    for sample in samples:
        actual = (sample["canonical_bitmap0"], sample["canonical_bitmap1"])
        if actual != expected:
            raise RearmCostError(
                f"canonical bitmap is not dense UNIQUE/{expected_pages}: {actual}")
        if sample["canonical_dirty_pages"] != expected_pages or \
                sample["rearm_pages"] != expected_pages:
            raise RearmCostError("report dirty/rearm page count differs")
        result.append({
            "sample": sample["sample"], "warmup": sample["warmup"],
            "bitmap": [actual[0], actual[1]],
            "canonical_dirty_pages": sample["canonical_dirty_pages"],
            "rearm_pages": sample["rearm_pages"],
        })
    if len(result) != 6:
        raise RearmCostError(f"expected six report samples, got {len(result)}")
    return result


def source_lines(blob: bytes, first: str, last: str) -> dict[str, int]:
    lines = blob.decode().splitlines()
    starts = [index + 1 for index, line in enumerate(lines) if first in line]
    ends = [index + 1 for index, line in enumerate(lines) if last in line]
    if len(starts) != 1 or not ends:
        raise RearmCostError(f"cannot locate source range: {first!r} .. {last!r}")
    end = next((value for value in ends if value >= starts[0]), None)
    if end is None:
        raise RearmCostError(f"source range is reversed: {first!r} .. {last!r}")
    return {"start_line": starts[0], "end_line": end}


def source_function_lines(blob: bytes, signature: str) -> dict[str, int]:
    lines = blob.decode().splitlines()
    starts = [index for index, line in enumerate(lines) if signature in line]
    if len(starts) != 1:
        raise RearmCostError(f"cannot locate unique function: {signature!r}")
    start = starts[0]
    depth = 0
    opened = False
    for index in range(start, len(lines)):
        depth += lines[index].count("{")
        if "{" in lines[index]:
            opened = True
        depth -= lines[index].count("}")
        if opened and depth == 0:
            return {"start_line": start + 1, "end_line": index + 1}
    raise RearmCostError(f"unterminated function: {signature!r}")


def write_outputs(output: Path, static_audit: dict[str, Any],
                  work_model: dict[str, Any], markdown: str,
                  results: dict[str, Any]) -> None:
    targets = {
        "static-path-audit.json": static_audit,
        "work-model.json": work_model,
    }
    paths = [output / name for name in targets] + [
        output / "phase-a-callgraph.md", output / "stage3-results.json"]
    existing = [path for path in paths if path.exists()]
    if existing:
        raise RearmCostError(f"refusing to overwrite existing outputs: {existing}")
    output.mkdir(parents=True, exist_ok=True)
    for name, value in targets.items():
        (output / name).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    (output / "phase-a-callgraph.md").write_text(markdown)
    recorded_results = dict(results)
    recorded_results["outputs"] = {
        name: {"sha256": sha256(output / name)}
        for name in (*targets, "phase-a-callgraph.md")
    }
    (output / "stage3-results.json").write_text(
        json.dumps(recorded_results, indent=2, sort_keys=True) + "\n")


def analyze(repo_root: Path, inputs_path: Path) \
        -> tuple[dict[str, Any], dict[str, Any], str, dict[str, Any]]:
    nax = repo_root / "ext/NaxSoftware"
    require_hash(inputs_path, EXPECTED_INPUT_SHA256, "stage1 inputs")
    frozen = load_json(inputs_path)
    if frozen.get("status") != "PASS":
        raise RearmCostError("stage1 freeze did not pass")
    tested = frozen["heads"]["tested_firmware_naxsoftware"]
    analysis_head = frozen["heads"]["analysis_work_heads"]["naxsoftware"]

    wp_source_path = "benchmarks/dirtygen/src/dirtygen_wp_epoch.c"
    perf_source_path = "benchmarks/dirtygen/src/dirtygen_perf_epoch.c"
    wp_blob = git_blob(nax, tested, wp_source_path)
    perf_blob = git_blob(nax, tested, perf_source_path)
    source_records = []
    for path, blob in ((wp_source_path, wp_blob), (perf_source_path, perf_blob)):
        current = git_blob(nax, analysis_head, path)
        if current != blob:
            raise RearmCostError(f"tested/current source blob differs: {path}")
        source_records.append({
            "path": path,
            "tested_blob": command("git", "-C", str(nax), "rev-parse",
                                   f"{tested}:{path}").strip(),
            "analysis_blob": command("git", "-C", str(nax), "rev-parse",
                                     f"{analysis_head}:{path}").strip(),
            "sha256": hashlib.sha256(blob).hexdigest(),
            "identical": True,
        })
    source_locations = {
        "first_set_bit": {
            "path": wp_source_path,
            **source_lines(wp_blob, "static uint64_t first_set_bit(",
                           "return bit;"),
        },
        "dirtygen_wp_rearm_from_bitmap": {
            "path": wp_source_path,
            **source_function_lines(
                wp_blob, "void dirtygen_wp_rearm_from_bitmap("),
        },
        "read_cycle_ordered": {
            "path": perf_source_path,
            **source_lines(perf_blob, "static inline uint64_t read_cycle_ordered(",
                           "return value;"),
        },
        "single_rearm_call": {
            "path": perf_source_path,
            **source_lines(perf_blob, "dirtygen_wp_rearm_from_bitmap(",
                           "t_clear = read_cycle_ordered();"),
        },
    }

    elf_audits = []
    common_shape: dict[str, Any] | None = None
    for record in sorted(frozen["phase5_formal_measurement"]["elfs"],
                         key=lambda item: (
                             int(item["configuration"].rsplit(":", 1)[1]),
                             item["backend"])):
        elf = nax / record["elf"]["path"]
        require_hash(elf, record["elf"]["sha256"], "measurement ELF")
        nm_text = command("riscv64-linux-gnu-nm", "-n", str(elf))
        objdump_text = command("riscv64-linux-gnu-objdump", "-d", str(elf))
        assert isinstance(nm_text, str) and isinstance(objdump_text, str)
        audit = audit_elf_disassembly(nm_text, objdump_text)
        shape = {
            "function_range": audit["function_range"],
            "key_pcs": audit["key_pcs"],
            "timing_boundary": audit["timing_boundary"],
        }
        if common_shape is None:
            common_shape = shape
        elif shape != common_shape:
            raise RearmCostError("rearm code/timing shape differs across eight ELFs")
        elf_audits.append({
            "configuration": record["configuration"],
            "backend": record["backend"],
            "elf": record["elf"],
            "workload_sha256": record["workload_sha256"],
            "timed_window_sha256": record["timed_window_sha256"],
            "layout": record["layout"],
            "audit": audit,
        })
    assert common_shape is not None

    phase5_reports: dict[tuple[int, str], list[dict[str, Any]]] = {}
    for record in frozen["phase5_formal_measurement"]["reports"]:
        path = nax / record["report"]["path"]
        require_hash(path, record["report"]["sha256"], "Phase 5 report")
        pages = int(record["configuration"].rsplit(":", 1)[1])
        samples = report_bitmaps(load_json(path), pages)
        phase5_reports.setdefault((pages, record["backend"]), []).append({
            "block": record["block"], "report": record["report"],
            "samples": samples,
        })
    if len(phase5_reports) != 8 or any(len(value) != 2
                                      for value in phase5_reports.values()):
        raise RearmCostError("Phase 5 reports do not close eight E0/E1 artifacts")

    endpoint_trace_validation = []
    for source in sorted(
            frozen["phase4_existing_dynamic_evidence"]["sources"],
            key=lambda item: (int(item["configuration"].rsplit(":", 1)[1]),
                              item["backend"])):
        elf = nax / source["elf"]["path"]
        trace = nax / source["trace"]["path"]
        report = nax / source["report"]["path"]
        require_hash(elf, source["elf"]["sha256"], "Phase 4 ELF")
        require_hash(trace, source["trace"]["sha256"], "Phase 4 trace")
        require_hash(report, source["report"]["sha256"], "Phase 4 report")
        nm_text = command("riscv64-linux-gnu-nm", "-n", str(elf))
        objdump_text = command("riscv64-linux-gnu-objdump", "-d", str(elf))
        assert isinstance(nm_text, str) and isinstance(objdump_text, str)
        audit = audit_elf_disassembly(nm_text, objdump_text)
        with trace.open("r", encoding="utf-8", errors="replace") as stream:
            intervals = parse_trace_intervals(stream, audit)
        pages = int(source["configuration"].rsplit(":", 1)[1])
        model = commit_model(source["backend"], dense_bitmap(pages))
        if len(intervals) != 6:
            raise RearmCostError(
                f"expected six trace intervals, got {len(intervals)}")
        checked_keys = (
            "complete_timestamp_interval_commits", "function_commits",
            "bitmap_words_read", "pending_checks", "shift_loop_iterations",
            "page_bounds_checks", "target_pte_loads", "target_pte_stores",
            "metrics_loads", "metrics_stores",
        )
        for interval in intervals:
            for key in checked_keys:
                if interval[key] != model[key]:
                    raise RearmCostError(
                        f"trace/model mismatch for {source['configuration']} "
                        f"{source['backend']} {key}: {interval[key]} != {model[key]}")
        endpoint_trace_validation.append({
            "configuration": source["configuration"],
            "backend": source["backend"],
            "trace_sha256": source["trace"]["sha256"],
            "samples": len(intervals),
            "checked_keys": list(checked_keys),
            "unique_dynamic_counts": {
                key: sorted({item[key] for item in intervals})
                for key in checked_keys
            },
            "status": "PASS",
        })

    work_rows = []
    for pages in VALUES:
        bitmap = dense_bitmap(pages)
        for backend in BACKENDS:
            model = commit_model(backend, bitmap)
            work_rows.append({
                "pages": pages,
                "backend": backend,
                "canonical_bitmap": list(bitmap),
                **model,
                "evidence_level": (
                    "STATIC_CFG_AND_DYNAMIC_TRACE"
                    if pages in (1, 128)
                    else "STATIC_EXACT_DENSE_BITMAP_CONFIRMED_BY_REPORT"
                ),
            })

    static_audit = {
        "schema": SCHEMA,
        "status": "PASS",
        "inputs_sha256": EXPECTED_INPUT_SHA256,
        "tested_firmware_head": tested,
        "analysis_head": analysis_head,
        "source_identity": source_records,
        "tooling": {
            "analyzer": {
                "path": "benchmarks/dirtygen/tools/"
                        "analyze_dirtygen_wp_rearm_cost.py",
                "sha256": sha256(Path(__file__).resolve()),
            },
            "unit_test": {
                "path": "benchmarks/dirtygen/tests/"
                        "test_dirtygen_wp_rearm_cost.py",
                "sha256": sha256(
                    nax / "benchmarks/dirtygen/tests/"
                    "test_dirtygen_wp_rearm_cost.py"),
            },
        },
        "source_locations": source_locations,
        "elf_count": len(elf_audits),
        "elf_audits": elf_audits,
        "common_shape": common_shape,
        "phase5_dense_bitmap_evidence": {
            "source_count": 16,
            "raw_sample_count": 96,
            "groups": [
                {"pages": pages, "backend": backend,
                 "blocks": sorted(item["block"] for item in records),
                 "samples": sum(len(item["samples"]) for item in records),
                 "bitmap": list(dense_bitmap(pages))}
                for (pages, backend), records in sorted(phase5_reports.items())
            ],
        },
        "endpoint_trace_validation": endpoint_trace_validation,
        "trace_interval_count": sum(item["samples"]
                                    for item in endpoint_trace_validation),
        "phase_c_diagnostic_runs": 0,
    }

    work_model = {
        "schema": "shdlt-dirtygen-wp-rearm-work-model-v1",
        "status": "PASS",
        "basis": {
            "function_cfg": common_shape,
            "bitmap_shape": "dense low-bit prefix over two uint64_t words",
            "first_set_bit": "inlined repeated logical right-shift loop",
            "function_formula": {
                "wp-dirty": "17 + 20*N + 4*S",
                "shdlt": "20 + 20*N + 4*S",
            },
            "complete_interval_formula": {
                "wp-dirty": "32 + 20*N + 4*S",
                "shdlt": "35 + 20*N + 4*S",
            },
            "S": "sum of each selected bit position within its 64-bit word",
            "fixed_outside_function_commits": 15,
        },
        "rows": work_rows,
        "classification": {
            "target_pte_rmw": "one load/AND/store per dirty page",
            "metrics_update": "one load/add/store per dirty page",
            "bit_scan": "current software implementation choice; repeated from bit zero",
            "hfence": "outside rearm_cycles and accounted separately",
            "cycle_contribution_by_instruction_class": None,
            "cycle_contribution_status": "NOT_COLLECTED_IN_PHASE_A",
        },
    }

    table_rows = []
    for pages in VALUES:
        wp = next(row for row in work_rows
                  if row["pages"] == pages and row["backend"] == "wp-dirty")
        sh = next(row for row in work_rows
                  if row["pages"] == pages and row["backend"] == "shdlt")
        table_rows.append(
            f"| {pages} | 2 | {wp['set_bit_searches']} | "
            f"{wp['shift_loop_iterations']:,} | {wp['target_pte_loads']} | "
            f"{wp['target_pte_stores']} | {wp['metrics_loads']}/{wp['metrics_stores']} | "
            f"{wp['function_commits']:,} | {sh['function_commits']:,} | "
            f"{wp['complete_timestamp_interval_commits']:,} | "
            f"{sh['complete_timestamp_interval_commits']:,} |"
        )
    rearm_pc = common_shape["function_range"]["start"]
    timing = common_shape["timing_boundary"]
    markdown = f"""# Phase A：公共 rearm 静态路径与工作量

状态：**PASS**
下一停止点：`PHASE_B_EXISTING_DYNAMIC_EVIDENCE_READY`

## 输入对应关系

- tested firmware：`{tested}`
- analysis HEAD：`{analysis_head}`
- 两个相关固件源码在tested与analysis HEAD之间blob相同。
- 8/8 Phase 5 measurement ELF及16份E0/E1 report哈希匹配冻结输入。
- 现有Phase 4 UNIQUE/1、128四份trace共24个rearm区间通过静态模型校验。

## 源码与调用图

```text
dirtygen_perf_epoch.c:43-50  read_cycle_ordered
  rdcycle起点
  → helper尾部fence/ret
  → dirtygen_perf_collect中的参数准备
  → dirtygen_wp_rearm_from_bitmap call
      dirtygen_wp_epoch.c:104-112  first_set_bit（已内联）
      dirtygen_wp_epoch.c:114-160  两个bitmap word循环
        → 读取pending word
        → 对每个置位项从bit 0逐位右移查找
        → page边界检查
        → 目标PTE load / AND clear-mask / store
        → metrics pages load / add / store
  → 第二次ordered-cycle helper的入口fence/rdcycle终点
  → release / HFENCE.GVMA / acquire（rearm窗口外）
```

冻结ELF中公共函数入口为`{rearm_pc}`；`first_set_bit()`没有独立调用或库helper。目标PTE load/store分别位于`{common_shape['key_pcs']['target_pte_load']}`和`{common_shape['key_pcs']['target_pte_store']}`。没有除法helper、递归PTE查找或其他函数调用。

## 准确计时边界

代表性布局：第一次cycle helper call `{timing['pre_cycle_call']}`，rearm call `{timing['rearm_call']}`，第二次cycle helper call `{timing['post_cycle_call']}`；release、HFENCE和acquire分别为`{timing['release_fence']}`、`{timing['hfence_gvma']}`、`{timing['acquire_fence']}`。

公共函数之外仍有固定15条位于两个`rdcycle`之间的退休指令：第一次helper尾部2条、参数准备及rearm call 11条、第二次helper call 1条、第二次helper入口fence 1条。因此必须区分“函数内部commit”和“完整时间戳区间commit”。HFENCE明确在终点之后。

## 软件工作量

`S`为每个64-bit word中所有置位bit位置之和。当前UNIQUE bitmap是连续低位前缀；1/8/32/128页的`S`分别为0/28/496/4032。

| pages | bitmap loads | searches | shifts | PTE loads | PTE stores | metrics L/S | WP function I | SHDLT function I | WP full interval I | SHDLT full interval I |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
{chr(10).join(table_rows)}

函数内部公式由实际CFG基本块推导：WP为`17 + 20*N + 4*S`，SHDLT为`20 + 20*N + 4*S`。SHDLT仅在clear-mask选择入口多3条固定指令，之后两者进入完全相同的bitmap、PTE RMW和metrics路径。完整区间分别再加固定15条。

## 证据等级和阶段边界

- 1页和128页：`STATIC_CFG_AND_DYNAMIC_TRACE`；24/24 trace区间逐项匹配完整区间commit、函数commit、shift及PTE/metrics访问指令数。
- 8页和32页：`STATIC_EXACT_DENSE_BITMAP_CONFIRMED_BY_REPORT`；冻结ELF函数机器码相同，12/12 sample的canonical bitmap均为预期稠密前缀。
- 单类指令的周期贡献：`NOT_COLLECTED_IN_PHASE_A`。本阶段不把静态指令数乘假定CPI，也不推断cache或单次PTE访问延迟。
- 新增仿真：0。Phase B将使用现有正式cycles和trace继续量化。
"""

    results = {
        "schema": "shdlt-dirtygen-wp-rearm-phase-a-results-v1",
        "status": "PASS",
        "stage": "PHASE_A_STATIC_PATH",
        "checks": {
            "tested_source_identity": True,
            "measurement_elfs": {"passed": 8, "expected": 8},
            "phase5_reports": {"passed": 16, "expected": 16},
            "phase5_raw_samples": {"passed": 96, "expected": 96},
            "endpoint_trace_intervals": {"passed": 24, "expected": 24},
            "common_function_machine_code": True,
            "complete_timestamp_interval_counted": True,
            "hfence_outside_rearm": True,
            "new_simulation_runs": 0,
        },
        "outputs": ["static-path-audit.json", "work-model.json",
                    "phase-a-callgraph.md"],
        "next_stop": "PHASE_B_EXISTING_DYNAMIC_EVIDENCE_READY",
    }
    return static_audit, work_model, markdown, results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, required=True)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        static_audit, work_model, markdown, results = analyze(
            args.repo_root.resolve(), args.inputs.resolve())
        write_outputs(args.output.resolve(), static_audit, work_model,
                      markdown, results)
    except RearmCostError as error:
        print(f"error: {error}", file=__import__("sys").stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
