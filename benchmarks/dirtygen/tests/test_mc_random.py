"""Deterministic inputs, production data oracle, actual store trace and pairing."""
import csv
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import yaml

from tests.test_mc_access_tools import access_console
from tools.analysis import mc_random as report, wp_epoch_compare
from tools.audits import pack_mc_access, wp_measurement as static, wp_measurement_trace
from tools.inputs import mc_random as random
from tools.inputs.mc_access_plans import PLANS, documents, _matrix
from tools.reporting import epoch, mc_random as parser, parse, wp_epoch
from tools.reporting import wp_measurement as wire
from tools.shared import mc_access
from tools.shared.input_files import path_bindings, substitute_paths


BENCH = PLANS.parents[1]


def config():
    cfg = yaml.safe_load((PLANS.parent / "mc-access.yaml").read_text())
    cfg["random"] = yaml.safe_load((PLANS.parent / "mc-random.yaml").read_text())
    cfg["elf_name"] = cfg["random"]["elf_name"]
    return cfg


def example(backend, block="G"):
    name = "uniform-random-private"
    _, dims, streams, _ = random.inputs(name, 1, 4, 2)
    spec = dict(workload=name, value=4, hart_count=1, backend=backend, workload_seed=2,
                sequence_sha256=dims["sequence_sha256"], mode="architecture", block=block)
    if backend == "no-tracking":
        return reference(dims), spec
    output = []
    for line in access_console("unique-private", 1, 4, backend).splitlines():
        prefix, *tokens = line.split()
        row = epoch.parse_fields(tokens, prefix)
        if "workload" in row:
            row.update(workload="UNIFORM_RANDOM_PRIVATE", stores_per_hart=512)
        if prefix.endswith("_BEGIN"):
            row.update(random.wire_identity(dims))
            row = {k: row[k] for k in wire.RANDOM_BEGIN_FIELDS}
        elif prefix.endswith("_HART"):
            instret = random.INSTRET + (800 if backend == "wp-dirty" else 0)
            row.update(operations=512, instret_end=row["instret_start"] + instret, workload_instret=instret)
        elif prefix.endswith("_SAMPLE"):
            row["total_operations"] = 512
        elif prefix.endswith("_FAULT"):
            row["page"] = streams[0]["first_visit_order"][row["fault_index"]]
        output.append(" ".join([prefix.replace(mc_access.PREFIX, random.PREFIX),
                                *(f"{k}={v}" for k, v in row.items())]))
    return "\n".join(output), spec


def reference(dims):
    rows = []

    def emit(tag, values):
        rows.append(" ".join([random.REF_PREFIX + "_" + tag, *(f"{k}={v}" for k, v in values.items())]))
    identity = dict(hart_count=1, workload="UNIFORM_RANDOM_PRIVATE", baseline="B0")
    emit("BEGIN", dict(abi=2, **identity, **random.wire_identity(dims), samples=6))
    for i in range(6):
        stamp = dict(sample=i, warmup=int(i == 0), repetition=max(i-1, 0))
        sample = dict.fromkeys(parser.SAMPLE_FIELDS, 0)
        sample.update(**stamp, **identity, total_operations=512, max_local_cycles=800)
        emit("SAMPLE", sample)
        row = dict.fromkeys(parser.HART_FIELDS, 0)
        row.update(**stamp, cycle_start=200, cycle_end=1000, workload_cycles=800,
                   operations=512, instret_end=random.INSTRET, workload_instret=random.INSTRET,
                   scause=10, done=1)
        emit("HART", row)
    emit("END", dict(samples=6, failures=0, status=0))
    return "\n".join(rows)


class RandomInputTest(unittest.TestCase):
    def test_random_archive_inventories(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths_file = Path(tmp) / "ext/NaxSoftware/benchmarks/dirtygen/experiments/plans/paths.yaml"
            paths_file.parent.mkdir(parents=True)
            paths_file.write_bytes((PLANS / "paths.yaml").read_bytes())
            paths = path_bindings(paths_file)
            plans = Path(substitute_paths(random.PLAN_ROOT, paths))
            access = yaml.safe_load((PLANS.parent / "mc-access.yaml").read_text())
            for experiment, suite, cfg in (("mc-access", "gate", access),
                                           ("mc-access", "architecture", access),
                                           ("mc-same-pte", "gate", access),
                                           ("mc-random", "gate", config()),
                                           ("mc-random", "architecture", config())):
                root = paths_file.parent if experiment == "mc-access" else plans
                folder = root / f"{experiment}-{suite}"
                folder.mkdir(parents=True)
                docs = documents(cfg, suite, experiment)
                for key in ("input-files", "result-files"):
                    (folder / (key + ".yaml")).write_text(yaml.safe_dump(
                        dict(paths_file=str(paths_file), **docs[key])))
            for raw in (False, True):
                access_files = pack_mc_access.members(paths, access_only=True, raw=raw, with_inputs=False)
                self.assertEqual({name.split("/")[0] for name in access_files},
                                 {"mc-access-gate", "mc-access-architecture"})
                self.assertEqual(sum(name.endswith("/console.log") for name in access_files), 360)
                self.assertEqual(sum(name.endswith("/audit-trace.log") for name in access_files), 80)
                gates = pack_mc_access.members(paths, random_gates=True, raw=raw, with_inputs=False)
                self.assertEqual({name.split("/")[0] for name in gates}, {"mc-same-pte-gate", "mc-random-gate"})
                for suffix, count in (("/console.log", 92), ("/audit-trace.log", 92),
                                      (".elf", 46), ("/sequence.json", 40),
                                      ("/report.json", 0 if raw else 92),
                                      ("/result-files.json", 0 if raw else 2)):
                    self.assertEqual(sum(name.endswith(suffix) for name in gates), count, suffix)
                files = pack_mc_access.members(paths, random_architecture=True, raw=raw, with_inputs=False)
                self.assertTrue(all(name.startswith("mc-random-architecture/") for name in files))
                for suffix, count in (("/console.log", 1375), ("/audit-trace.log", 0),
                                      ("-no-tracking-architecture/console.log", 275),
                                      (".elf", 825), ("/sequence.json", 825),
                                      ("/report.json", 0 if raw else 1375)):
                    self.assertEqual(sum(name.endswith(suffix) for name in files), count, suffix)
                for output in ("audit.json", "result-files.json", "comparison/per-hart.csv",
                               "comparison/wp-faults.csv", "comparison/comparison.json"):
                    self.assertEqual("mc-random-architecture/" + output in files, not raw)
                self.assertEqual(pack_mc_access.members(paths, raw=raw, with_inputs=False),
                                 access_files | gates | files)

    def test_random_report_archive_selection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = root / "generated"
            report.mkdir()
            names = {"MC_RANDOM_ACCESS.adoc", "summary.json", "streams.csv",
                     "mc-random-architecture-pairs.csv", "mc-random-gate-events.csv"}
            for name in names | {"stale.csv"}:
                (report / name).touch()
            self.assertEqual(dict(pack_mc_access.report_members(report)),
                             {"mc-random-report/" + name: report / name for name in names})
            (report / "mc-same-pte-gate-events.csv").symlink_to(root / "outside")
            (root / "outside").touch()
            with self.assertRaisesRegex(ValueError, "unsafe report path"):
                dict(pack_mc_access.report_members(report))

    def test_matrix_and_one_page_alias(self):
        c = config()
        plans = documents(c, "gate", "mc-same-pte")
        self.assertEqual(len(plans["execution"]["execution"]["tasks"]), 12)
        for suite, count, requests in (("gate", 20, 80), ("architecture", 275, 1375)):
            plans = documents(c, suite, "mc-random")
            self.assertIn("${benchmark}/linker_perf_mc_random.ld",
                          plans["input-files"]["files"]["inputs"])
            tasks = plans["execution"]["execution"]["tasks"]
            self.assertEqual(len(tasks), requests)
            self.assertEqual(len({t["id"] for t in tasks}), requests)
            self.assertEqual(len(plans["artifacts"]["selections"]), count * (2 if suite == "gate" else 3))
            self.assertEqual(len(plans["comparison"]["pairs"]), 2 * count)
            for t in tasks:
                self.assertEqual(mc_access.AUDIT_TRACE_FLAG in t["argv"], suite == "gate")
                self.assertNotIn("--trace-all", t["argv"])
                self.assertNotIn("--with-rvls-log", t["argv"])
            ids = [t["id"] for t in tasks]
            for pair in plans["comparison"]["pairs"]:
                self.assertEqual(ids.index(pair["wp"]) - ids.index(pair["shdlt"]),
                                 1 if pair["selection"]["block"] == "E1" else -1)
        refs = [p["reference"] for p in plans["comparison"]["pairs"]]
        self.assertEqual(len(set(refs)), 275)
        self.assertEqual(len({r for r in refs if "single-page-control" in r}), 5)

    def test_all_sequences(self):
        hashes = {}
        for _, name, pages, harts, dims, _, _ in _matrix(config(), "architecture", "mc-random"):
            seed = dims["workload_seed"]
            pattern, layout = name.rsplit("-", 1)
            data, _, streams, bitmap = random.inputs(name, harts, pages, seed)
            self.assertEqual(len(data), harts*1024)
            self.assertEqual(hashlib.sha256(data).hexdigest(), dims["sequence_sha256"])
            dirty = set()
            for h, info in enumerate(streams):
                ids = struct.unpack_from("<512H", data, h * 1024)
                self.assertTrue(all(p < pages for p in ids))
                base = h * pages if layout == "private" else 0
                last = {base + p: n for n, p in enumerate(ids, 1)}
                dirty.update(last)
                self.assertEqual(list(last.items()), info["last_writes"])
                self.assertEqual(list(last), info["first_visit_order"])
                self.assertEqual(info["actual_page_switches"], sum(a != b for a, b in zip(ids, ids[1:])))
                if pages == 1:
                    self.assertIsNone(seed)
                    self.assertEqual(set(ids), {0})
                    self.assertIsNone(info["executed_bursts"])
                    continue
                key = pattern, pages, h, seed
                self.assertEqual(hashes.setdefault(key, info["sequence_sha256"]), info["sequence_sha256"])
                seq = random.stream(pattern, pages, seed, h)
                if pattern == "uniform-random":
                    self.assertIsNone(info["requested_bursts"])
                else:
                    rebuilt = []
                    for i, (p, requested, actual) in enumerate(zip(seq.segment_pages, seq.requested_lengths,
                                                                  seq.executed_lengths, strict=True)):
                        self.assertTrue(1 <= requested <= 8)
                        self.assertEqual(actual, min(requested, 512-len(rebuilt)))
                        if pattern == "round-robin-burst":
                            self.assertEqual(p, i % pages)
                        elif i:
                            self.assertNotEqual(p, seq.segment_pages[i-1])
                        rebuilt.extend([p]*actual)
                    self.assertEqual(tuple(rebuilt), ids)
            self.assertEqual(sum(1 << p for p in dirty), bitmap)
            self.assertEqual(dims["distinct_dirty_pages"], len(dirty))
        self.assertEqual(len(hashes), 216)
        self.assertEqual(len(set(hashes.values())), 216)
        self.assertEqual(random.stream("uniform-random", 4, 2, 0).page_ids[:5], (2, 2, 3, 0, 1))
        self.assertEqual(random.inputs("random-burst-private", 4, 64, 2)[1]["distinct_dirty_pages"], 214)
        self.assertEqual(random.inputs("random-burst-shared", 2, 64, 101)[1]["distinct_dirty_pages"], 60)
        for name, pages, seed in (("single-page-control-private", 1, 2),
                                  ("random-burst-private", 1, 2), ("uniform-random-shared", 4, 2)):
            with self.assertRaises(ValueError):
                random.inputs(name, 1, pages, seed)

    def test_firmware_oracle_and_input_mapping(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            template = (BENCH / "src/dirtygen_perf_mc_random.c").read_text()
            # Use host storage for the physical data and a host trap for a bad input.
            source = template.replace('__asm__ volatile("j fail");', '__builtin_trap();').replace(
                '#include "dirtygen_perf_mc.h"', '#include "dirtygen_perf_mc.h"\n'
                '#undef PERF_MC_TRACKED_DATA\nstatic uint64_t ram[512][512];\n'
                '#define PERF_MC_TRACKED_DATA ((uintptr_t)ram)')
            table = (BENCH / "src/dirtygen_perf_mc_page_table.c").read_text().replace(
                '__asm__ volatile("fence rw,rw" ::: "memory")', '__atomic_thread_fence(__ATOMIC_SEQ_CST)')
            (folder / "pages.inc").write_text(table)
            (folder / "oracle.c").write_text(source + r"""
#include <assert.h>
#include <stdio.h>
_Alignas(4096) uint8_t dirtygen_perf_mc_stack_space[16384];
_Alignas(16384) static uint64_t root[2048], l1[512], l2[1024], image_page[512], control[512];
#undef PERF_MC_SHARED_ROOT
#undef PERF_MC_SHARED_L1
#undef PERF_MC_SHARED_L2
#undef PERF_MC_SHARED_CONTROL
#undef PERF_MC_GUEST_IMAGE
#define PERF_MC_SHARED_ROOT ((uintptr_t)root)
#define PERF_MC_SHARED_L1 ((uintptr_t)l1)
#define PERF_MC_SHARED_L2 ((uintptr_t)l2)
#define PERF_MC_SHARED_CONTROL ((uintptr_t)control)
#define PERF_MC_GUEST_IMAGE ((uintptr_t)image_page)
#include "pages.inc"
int main(void) {
  dirtygen_perf_mc_build_tables(NULL, 0);
  assert(l1[1] == pointer_pte((uintptr_t)&l2[512]));
  uint64_t input_leaf = l2[MC_RANDOM_IDS_GPA >> 12];
  assert(input_leaf == leaf_pte((uintptr_t)mc_random_ids, 0xd3));
  for (unsigned h = 0; h < DIRTYGEN_PERF_MC_MAX_HARTS; ++h) {
    assert(l2[(PERF_MC_RESULT_ALIAS_GPA >> 12) + h] ==
           leaf_pte(PERF_MC_RESULT_PAGE(h), PERF_MC_PTE_V | PERF_MC_PTE_R |
                    PERF_MC_PTE_W | PERF_MC_PTE_A | PERF_MC_PTE_D));
    for (unsigned s = 0; s < DIRTYGEN_PERF_MC_RUNS; ++s) {
      uintptr_t slot = mc_random_result_slot(h, s);
      assert(slot == PERF_MC_RESULT_PAGE(h) + 4096 * s + (h < 2 ? 0x900 : 0x500));
      assert(slot >= PERF_MC_LOG_BUFFER(h) + 8 * DIRTYGEN_PERF_MC_LOG_CAPACITY);
      assert(slot + MC_RANDOM_RESULT_BYTES + 64 <= PERF_MC_HART_BASE(h + 1));
      for (unsigned line = 0; line <= MC_RANDOM_RESULT_BYTES; line += 64) {
        unsigned set = ((slot + line) / 64) % 64;
        assert(set / 16 != h);  /* Includes the optional rearm cache line. */
      }
    }
  }
  unsigned flags = MC_RANDOM_BACKEND == 2 ? 0xd7 : MC_RANDOM_BACKEND == 1 ? 0x57 : 0x53;
  for (unsigned page = 0; page < 512; ++page)
    assert((dirtygen_perf_mc_read_tracked_pte(page) & 0xff) == flags);
  if (MC_RANDOM_BACKEND == 2) {
    dirtygen_perf_mc_rearm_ptes(1);
    assert(l2[MC_RANDOM_IDS_GPA >> 12] == input_leaf);
  }
  mc_random_init_oracle();
  for (unsigned h = 0; h < 4; ++h) {
    for (unsigned i = 0; i < 512; ++i) {
      unsigned p = mc_random_ids[h][i] + (MC_RANDOM_SHARED ? 0 : h * MC_RANDOM_PAGES);
      assert(mc_random_visited(h, p));
      ram[p][MC_RANDOM_SHARED ? 8*h : 0] = i + 1;
    }
  }
  assert(!mc_random_visited(0, UINT64_MAX));
  assert(mc_random_data_errors() == 0);
  ram[511][511] = 3;
  assert(mc_random_data_errors() == 1);
  ram[mc_random_ids[0][511]][0] = 511;
  assert(mc_random_data_errors() == 2);
  printf("%lu", (unsigned long)mc_random_total);
}
""")
            for name, pages, seed in (("random-burst-private", 64, 2), ("random-burst-shared", 64, 2),
                                      ("single-page-control-shared", 1, None)):
                random.write_header(folder / "mc_random_input.h", name, 4, pages, seed)
                for backend in (0, 1, 2):
                    profile = "NO_TRACKING" if backend == 2 else "WP_EPOCH"
                    subprocess.run(["cc", "-std=c11", "-Werror", "-fsanitize=undefined",
                                    "-fno-sanitize-recover=all", "-DDIRTYGEN_PERF_MC_RANDOM",
                                    "-DDIRTYGEN_PERF_MC_ACCESS", "-DDIRTYGEN_PERF_MC_HARTS=4",
                                    f"-DDIRTYGEN_PERF_MC_{profile}", f"-DDIRTYGEN_PERF_WP_BACKEND={backend}",
                                    "-Iinclude", "-I" + directory, str(folder / "oracle.c"),
                                    "-o", str(folder / "test")], cwd=BENCH, check=True)
                    self.assertEqual(int(subprocess.check_output([folder / "test"])),
                                     random.inputs(name, 4, pages, seed)[1]["distinct_dirty_pages"])


class RandomEvidenceTest(unittest.TestCase):
    def test_selection_and_array_binding(self):
        stream, dims, _, _ = random.inputs("uniform-random-private", 1, 4, 2)
        spec = dict(workload="uniform-random-private", hart_count=1, value=4,
                    backend="wp-dirty", workload_seed=2, sequence_sha256=dims["sequence_sha256"])
        selection = struct.pack("<6Q4I", random.MAGIC, 2, 1, 10, 0, 6, 0, 1, 4, 2)
        table = dict(mc_random_ids=0x80040000, dirtygen_perf_mc_selection=0x80008240,
                     hart_state=0x800082c0, epoch_sync=0x800083c0)
        with patch.object(static.functional, "byte_range", return_value=stream.ljust(4096, b"\0")) as payload:
            self.assertEqual(static.audit_random_selection(None, table, selection, spec)["status"], "PASS")
            for name in table:
                with self.subTest(moved=name), self.assertRaises(static.AuditError):
                    static.audit_random_selection(None, {**table, name: table[name] + 64}, selection, spec)
            with self.assertRaises(static.AuditError):
                static.audit_random_selection(None, table, selection, dict(spec, backend="no-tracking"))
            payload.return_value = bytes(4096)
            with self.assertRaises(static.AuditError):
                static.audit_random_selection(None, table, selection, spec)

    def test_no_result_helper_call_in_fault_path(self):
        for target in ("result.isra.0", "mc_random_result_slot"):
            call = f"    800030b8:  124080e7    jalr ra,292(ra) # 80002100 <{target}>"
            with self.subTest(target=target), patch.object(static.functional, "disassembly", return_value=""), \
                    patch.object(static.functional, "function_disassembly", side_effect=["", call]):
                with self.assertRaisesRegex(static.AuditError, "result address helper"):
                    static.audit_repeat_static(None, access=True, random=True)

    def test_shared_guest_machine_code_including_input_pointer(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            selections = []
            workload = "random-burst-shared"
            _, meta, _, _ = random.inputs(workload, 4, 64, 17)
            for backend in ("wp-dirty", "shdlt", "no-tracking"):
                folder = base / backend
                subprocess.run(["make", "-s", "SUITE=perf-mc-random", "PERF_MC_HARTS=4",
                                "TOOLCHAIN_PREFIX=riscv64-elf", f"PERF_MC_WORKLOAD={workload}",
                                "RANDOM_PAGES=64", "RANDOM_WORKLOAD_SEED=17", f"PERF_WP_BACKEND={backend}",
                                f"BUILD_DIR={folder}", "all"], cwd=BENCH, check=True)
                elf, = folder.glob("*.elf")
                expected = dict(workload=workload, hart_count=4, value=64, workload_seed=17, backend=backend,
                                rearm_impl=mc_access.REARM, sequence_sha256=meta["sequence_sha256"])
                selections.append(dict(elf=str(elf), expected=expected))
            rows = static.audit_repeat_selections(base, selections, access=True, random=True, references=True)
            self.assertEqual(len({r["workload_sha256"] for r in rows}), 1)
            table = static.functional.symbols(elf)
            start, end = table["dirtygen_perf_mc_guest_start"], table["dirtygen_perf_mc_timed_start"]
            # Load the array GPA and add tp * 1024 before starting the clock.
            setup = struct.pack("<III", random.GPA | 0x637, 0x00a21293, 0x00560633)
            self.assertIn(setup, static.functional.byte_range(elf, start, end))

    def test_plan_through_parser_pairs_and_reference(self):
        c = config()
        c["harts"] = [1]
        c["suites"]["architecture"]["per_hart_values"] = [4]
        c["random"].update(patterns=["uniform-random"], workload_seeds=[2])
        plans = documents(c, "architecture", "mc-random")
        plan = plans["comparison"]
        parsing = plans["parsing"]["parsing"]
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            tasks = plans["execution"]["execution"]["tasks"]
            for src, spec, task in zip(parsing["sources"], plan["sources"], tasks, strict=True):
                name = src["id"]
                console = base / (name + ".log")
                console.write_text(example(src["expected"]["backend"])[0])
                record = dict(console=str(console), task_id=name, exit_code=0, timed_out=False,
                              interrupted=False, ended_at="done", argv=task["argv"])
                src.update(console=str(console), execution_record=name + ".json", output=name + "/report.json")
                (base / src["execution_record"]).write_text(json.dumps(record))
                spec["report"] = src["output"]
            parse.parse_plan(parsing, base)
            output = base / "comparison"
            result = wp_epoch_compare.analyze(plan, base, output)
            self.assertEqual(result["formal_pair_count"], 10)
            self.assertEqual(result["independent_reference_samples"], 5)
            (base / "parsing.json").write_text(json.dumps(dict(parsing=parsing)))
            (base / "execution.json").write_text(json.dumps(dict(execution=dict(tasks=tasks))))
            audits = dict(plans["audit"], parsing_inputs="parsing.json", execution_inputs="execution.json")
            _, dims, _, _ = random.inputs("uniform-random-private", 1, 4, 2)
            def selection(elf, expected):
                return dict(dims, workload=expected["workload"], hart_count=1, rearm_impl=mc_access.REARM,
                            workload_sha256="guest", timed_window_sha256="window", input_address=0x80040000)
            with patch.object(wp_measurement_trace, "audit_access_selection", side_effect=selection):
                audited = wp_measurement_trace.audit(audits, base)
                self.assertTrue(all(r["trace"]["status"] == "NOT_COLLECTED" for r in audited["sources"].values()))
                (base / "audit.json").write_text(json.dumps(audited))
                ref_source = parsing["sources"][-1]
                record = base / ref_source["execution_record"]
                argv = json.loads(record.read_text())
                argv["argv"].remove("--no-rvls-check")
                record.write_text(json.dumps(argv))
                with self.assertRaisesRegex(ValueError, "mode|RVLS"):
                    wp_measurement_trace.audit(audits, base)
            stats, pairs, counts = report.formal(base, c, "mc-random", {})
            self.assertEqual(counts["references"], 1)
            self.assertEqual(len(pairs), 10)
            self.assertTrue(all(r["reference_scope"] == "REFERENCE_ONLY" and "scope" not in r for r in pairs))
            self.assertEqual(stats[0]["reference_only"]["guest_runtime"]["count"], 5)
            self.assertEqual(stats[0]["metrics"]["runtime_speedup"]["count"], 10)
            cells = list(report.across_inputs(stats))
            self.assertEqual(len(cells), 1)
            self.assertEqual(cells[0]["metrics"]["runtime_speedup"]["count"], 1)
            page = report.render({}, cells, c, {})
            self.assertEqual(page.count("=== UNIFORM_RANDOM"), 2)
            self.assertEqual(page.count("|H1 |4 "), 2)
            with (output / "per-hart.csv").open() as stream:
                self.assertEqual(len(list(csv.DictReader(stream))), 20)
            for group in result["groups"]:
                self.assertEqual(len(group["no_tracking_reference"]), 5)
                self.assertTrue(all(r["no_tracking_workload_cycles"] == 800
                                    for r in group["no_tracking_reference"]))
                for row in group["formal_pairings"]:
                    self.assertEqual(row["epoch_gain"], row["runtime_gain"] - row["pause_penalty"])
                    self.assertEqual(row["first_dirty_fraction"], 4 / 512)
            ref = base / plan["sources"][-1]["report"]
            data = json.loads(ref.read_text())
            data["samples"][-1]["epoch_cycles"] = 0
            ref.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, "workload-only"):
                wp_epoch_compare.analyze(plan, base, base / "invalid")

    def test_wire_and_inputs(self):
        for backend in ("wp-dirty", "shdlt"):
            raw, expected = example(backend)
            parsed = parser.parse(io.StringIO(raw), expected, random.PREFIX)
            self.assertEqual(parsed["samples"][0]["canonical_dirty_pages"], 4)
            with self.assertRaises(wire.ReportError):
                wire.parse_console(io.StringIO(raw), "mc-access")
            for old, new in [("workload_seed=2", "workload_seed=17"), ("stores_per_hart=512", "stores_per_hart=513"),
                             ("canonical_bitmap0=15", "canonical_bitmap0=14"),
                             ("fault_sepc_errors=NOT_COLLECTED", "fault_sepc_errors=0")]:
                self.assertIn(old, raw)
                with self.assertRaises(wire.ReportError):
                    parser.parse(io.StringIO(raw.replace(old, new, 1)), expected, random.PREFIX)
            with self.assertRaises(ValueError):
                parser.parse(io.StringIO(raw), dict(expected, sequence_sha256="0"*64), random.PREFIX)

    def test_retired_stores_and_fault_order(self):
        raw, expected = example("wp-dirty")
        samples = parser.parse(io.StringIO(raw), expected, random.PREFIX)
        rows = []
        for _ in range(6):
            visited = set()
            rows.extend(["rv commit 0 100 00000013", "rv commit 0 10 c0002473"])
            for p in random.stream("uniform-random", 4, 2, 0).page_ids:
                if p not in visited:
                    rows.append("rv trap 0 0 23")
                    visited.add(p)
                rows.append("rv commit 0 18 01de3023")
            rows.extend(["rv commit 0 20 0830000f", "rv trap 0 0 10", "rv commit 0 200 00000013"])
        symbols = dict(dirtygen_perf_mc_epoch_start=256, dirtygen_perf_mc_epoch_end=512,
                       dirtygen_perf_mc_timed_start=16, dirtygen_perf_mc_timed_end=32,
                       dirtygen_perf_mc_guest_start=0, dirtygen_perf_mc_random_store=24)
        with patch.object(epoch, "symbol_values", return_value=symbols):
            def audit(lines):
                return wp_epoch.check_trace(iter(lines), samples, Path("fixture.elf"))
            self.assertEqual(audit(rows)["retired_target_stores"], [[512]]*6)
            for modified in (rows[:4]+rows[5:], rows[:-2]+rows[-1:], rows[:2]+rows[3:5]+rows[2:3]+rows[5:]):
                with self.assertRaises(wp_epoch.ReportError):
                    audit(modified)

    def test_shdlt_real_prefix_and_request_accounting(self):
        raw, expected = example("shdlt")
        doc = parser.parse(io.StringIO(raw), expected, random.PREFIX)
        lines = []
        for i in range(6):
            seen = set()
            lines.extend(["rv commit 0 100 00000013", "rv commit 0 10 c0002473"])
            for page in random.stream("uniform-random", 4, 2, 0).page_ids:
                if page not in seen:
                    attempt = 4*i + len(seen) + 1
                    slot = 0x82010000 + 8*len(seen)
                    gpa, pte = 0x10000 + 4096*page, 0x81005080 + 8*page
                    clean = 0x20480057 + (page << 10)
                    dirty = clean | 128
                    lines.extend([
                        f"rv mmu update-accept 0 1 10 {slot:016x} 8 {clean:016x} {gpa:016x} 1 0",
                        "rv mmu update-redo 0 1 11 0",
                        f"rv mmu update-accept 0 1 12 {slot:016x} 8 {clean:016x} {gpa:016x} 1 0",
                        f"rv mmu physical-store 0 1 {attempt} 13 {slot:016x} 8 {gpa:016x} 0 pending",
                        f"rv mmu update-accept 0 1 14 {pte:016x} 8 {clean:016x} {dirty:016x} 1 1",
                        f"rv mmu pte-cas 0 1 {attempt} 15 {pte:016x} 8 {clean:016x} {dirty:016x} {clean:016x} 0 1",
                        f"rv mmu physical-store 0 1 {attempt} 13 {slot:016x} 8 {gpa:016x} 0 committed",
                        f"rv mmu store 0 {slot:016x} 8 {gpa:016x} 0",
                        f"rv mmu store 0 {pte:016x} 8 {dirty:016x} 0"])
                    seen.add(page)
                lines.append("rv commit 0 18 01de3023")
            lines.extend(["rv commit 0 20 0830000f", "rv trap 0 0 10", "rv commit 0 200 00000013"])
        symbols = dict(dirtygen_perf_mc_epoch_start=256, dirtygen_perf_mc_epoch_end=512,
                       dirtygen_perf_mc_timed_start=16, dirtygen_perf_mc_timed_end=32,
                       dirtygen_perf_mc_guest_start=0, dirtygen_perf_mc_random_store=24)
        with patch.object(epoch, "symbol_values", return_value=symbols), tempfile.TemporaryDirectory() as d:
            trace = wp_epoch.check_trace(iter(lines), doc, Path("fixture.elf"))
            self.assertEqual(trace["retired_target_stores"], [[512]]*6)
            run = Path(d) / "runs/test"
            run.mkdir(parents=True)
            (run / "report.json").write_text(json.dumps(doc))
            (run / mc_access.AUDIT_TRACE_FILE).write_text("\n".join(lines))
            source = dict(mode="architecture", elf="artifacts/test.elf", trace=trace)
            rows = list(report.gate_events(Path(d), "test", source))
            self.assertEqual(len(rows), 6)
            for row in rows:
                self.assertEqual(row["physical_log_write_attempts"], 8)
                self.assertEqual(row["physical_log_write_successes"], 4)
                self.assertEqual(row["valid_log_commits"], 4)
            with self.assertRaises(wp_epoch.ReportError):
                wp_epoch.check_trace(iter(lines[:8] + lines[9:]), doc, Path("fixture.elf"))

    def test_reference(self):
        text, expected = example("no-tracking", "R")
        doc = parser.parse(io.StringIO(text), expected, random.REF_PREFIX)
        self.assertEqual(doc["samples"][1]["workload_cycles"], 800)
        self.assertNotIn("epoch_cycles", doc["samples"][1])
        for old, new in [("baseline=B0", "baseline=B1"), ("idx_after=0", "idx_after=1"),
                         ("max_local_cycles=800", "max_local_cycles=200"),
                         ("workload_instret=4613", "workload_instret=0"),
                         ("status=0", "status=0 epoch_cycles=100")]:
            with self.assertRaises((RuntimeError, ValueError)):
                parser.parse(io.StringIO(text.replace(old, new, 1)), expected, random.REF_PREFIX)
